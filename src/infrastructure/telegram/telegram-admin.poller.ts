import type { AdminAgentUseCase } from '../../application/admin-agent.usecase.js';
import type { AgentProgressSink } from '../../domain/agent-types.js';
import type { Logger } from '../../domain/ports.js';
import {
  markdownToTelegramHtml,
  splitMarkdownForTelegram,
} from './telegram-markdown.js';

const POLL_TIMEOUT_SECONDS = 25;
const MAX_PREVIEW_CHARS = 3500;
const DEFAULT_TYPING_INTERVAL_MS = 4000;
const DEFAULT_DRAFT_THROTTLE_MS = 250;
const DEFAULT_EDIT_THROTTLE_MS = 900;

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

function formatStreamingPreview(text: string): string {
  const trimmed = text.trim();
  if (trimmed.length <= MAX_PREVIEW_CHARS) {
    return trimmed;
  }
  return `${trimmed.slice(0, MAX_PREVIEW_CHARS - 4)}...`;
}

class LiveReplySession {
  private readonly replyToMessageId: number;
  private readonly draftId: number;
  private readonly typingIntervalMs: number;
  private readonly draftThrottleMs: number;
  private readonly editThrottleMs: number;
  private readonly sendTyping: () => Promise<void>;
  private readonly sendDraft: (
    draftId: number,
    markdownText: string,
  ) => Promise<{ ok: boolean; unsupported?: boolean; retryAfterSec?: number }>;
  private readonly sendNewMessage: (markdownText: string, replyTo: number) => Promise<number>;
  private readonly editExistingMessage: (
    messageId: number,
    markdownText: string,
  ) => Promise<{ ok: boolean; retryAfterSec?: number }>;

  private typingTimer: NodeJS.Timeout | null = null;
  private flushTimer: NodeJS.Timeout | null = null;
  private draftSupported = true;
  private liveMessageId: number | null = null;
  private lastSentText = '';
  private pendingText: string | null = null;
  private flushing = false;
  private inFlight: Promise<void> = Promise.resolve();
  private nextAllowedUpdateAt = 0;
  private closed = false;

  constructor(params: {
    replyToMessageId: number;
    draftId: number;
    typingIntervalMs: number;
    draftThrottleMs: number;
    editThrottleMs: number;
    sendTyping: () => Promise<void>;
    sendDraft: (
      draftId: number,
      markdownText: string,
    ) => Promise<{ ok: boolean; unsupported?: boolean; retryAfterSec?: number }>;
    sendNewMessage: (markdownText: string, replyTo: number) => Promise<number>;
    editExistingMessage: (
      messageId: number,
      markdownText: string,
    ) => Promise<{ ok: boolean; retryAfterSec?: number }>;
  }) {
    this.replyToMessageId = params.replyToMessageId;
    this.draftId = params.draftId;
    this.typingIntervalMs = params.typingIntervalMs;
    this.draftThrottleMs = params.draftThrottleMs;
    this.editThrottleMs = params.editThrottleMs;
    this.sendTyping = params.sendTyping;
    this.sendDraft = params.sendDraft;
    this.sendNewMessage = params.sendNewMessage;
    this.editExistingMessage = params.editExistingMessage;
  }

  startTypingLoop(): void {
    void this.sendTyping();
    this.typingTimer = setInterval(() => {
      if (!this.closed) {
        void this.sendTyping();
      }
    }, this.typingIntervalMs);
  }

  createSink(): AgentProgressSink {
    return {
      onStatus: (statusText) => {
        this.scheduleUpdate(statusText);
      },
      onTextDelta: (accumulatedText) => {
        this.scheduleUpdate(accumulatedText);
      },
    };
  }

  private scheduleUpdate(rawText: string): void {
    if (this.closed) {
      return;
    }
    const preview = formatStreamingPreview(rawText);
    if (!preview || preview === this.lastSentText) {
      return;
    }
    this.pendingText = preview;
    this.scheduleFlushIfNeeded();
  }

  private scheduleFlushIfNeeded(): void {
    if (this.closed || !this.pendingText || this.flushing || this.flushTimer) {
      return;
    }

    const waitMs = Math.max(0, this.nextAllowedUpdateAt - Date.now());
    if (waitMs > 0) {
      this.flushTimer = setTimeout(() => {
        this.flushTimer = null;
        this.scheduleFlushIfNeeded();
      }, waitMs);
      return;
    }

    this.flushing = true;
    this.inFlight = this.flushOnce()
      .catch(() => {})
      .finally(() => {
        this.flushing = false;
        this.scheduleFlushIfNeeded();
      });
  }

  private async flushOnce(): Promise<void> {
    if (this.closed || !this.pendingText) {
      return;
    }
    const textToSend = this.pendingText;
    this.pendingText = null;
    if (textToSend === this.lastSentText) {
      return;
    }

    if (this.draftSupported && this.liveMessageId === null) {
      const draftRes = await this.sendDraft(this.draftId, textToSend);
      if (draftRes.ok) {
        this.lastSentText = textToSend;
        this.nextAllowedUpdateAt = Date.now() + this.draftThrottleMs;
        return;
      }
      if (draftRes.retryAfterSec) {
        this.nextAllowedUpdateAt = Date.now() + draftRes.retryAfterSec * 1000;
        return;
      }
      if (draftRes.unsupported) {
        this.draftSupported = false;
      }
    }

    if (this.liveMessageId === null) {
      this.liveMessageId = await this.sendNewMessage(textToSend, this.replyToMessageId);
      this.lastSentText = textToSend;
      this.nextAllowedUpdateAt = Date.now() + this.editThrottleMs;
      if (!this.closed) {
        void this.sendTyping();
      }
      return;
    }

    const editRes = await this.editExistingMessage(this.liveMessageId, textToSend);
    if (editRes.ok) {
      this.lastSentText = textToSend;
      this.nextAllowedUpdateAt = Date.now() + this.editThrottleMs;
      if (!this.closed) {
        void this.sendTyping();
      }
    } else if (editRes.retryAfterSec) {
      this.nextAllowedUpdateAt = Date.now() + editRes.retryAfterSec * 1000;
    }
  }

  async finalize(finalText: string): Promise<void> {
    this.stopTimers();
    this.closed = true;
    await this.inFlight;

    const chunks = splitMarkdownForTelegram(finalText, MAX_PREVIEW_CHARS);
    const firstChunk = chunks[0];
    if (!firstChunk) {
      return;
    }

    if (this.liveMessageId !== null) {
      if (firstChunk !== this.lastSentText) {
        const res = await this.editExistingMessage(this.liveMessageId, firstChunk);
        if (!res.ok) {
          await this.sendNewMessage(firstChunk, this.replyToMessageId);
        }
      }
      for (const extra of chunks.slice(1)) {
        await this.sendNewMessage(extra, this.replyToMessageId);
      }
      return;
    }

    for (const chunk of chunks) {
      await this.sendNewMessage(chunk, this.replyToMessageId);
    }
  }

  dispose(): void {
    this.closed = true;
    this.stopTimers();
  }

  private stopTimers(): void {
    if (this.typingTimer) {
      clearInterval(this.typingTimer);
      this.typingTimer = null;
    }
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
  }
}

export class TelegramAdminPoller {
  private readonly botToken: string;
  private readonly adminChatId: string;
  private readonly adminAgent: AdminAgentUseCase;
  private readonly logger: Logger;
  private readonly fetchFn: typeof fetch;
  private readonly typingIntervalMs: number;
  private readonly draftThrottleMs: number;
  private readonly editThrottleMs: number;
  private abortController: AbortController | null = null;
  private running = false;
  private offset = 0;
  private nextDraftId = 1;

  constructor(options: {
    botToken: string;
    adminChatId: string;
    adminAgent: AdminAgentUseCase;
    logger: Logger;
    fetchFn?: typeof fetch;
    typingIntervalMs?: number;
    draftThrottleMs?: number;
    editThrottleMs?: number;
  }) {
    this.botToken = options.botToken;
    this.adminChatId = options.adminChatId;
    this.adminAgent = options.adminAgent;
    this.logger = options.logger;
    this.fetchFn = options.fetchFn ?? fetch;
    this.typingIntervalMs = options.typingIntervalMs ?? DEFAULT_TYPING_INTERVAL_MS;
    this.draftThrottleMs = options.draftThrottleMs ?? DEFAULT_DRAFT_THROTTLE_MS;
    this.editThrottleMs = options.editThrottleMs ?? DEFAULT_EDIT_THROTTLE_MS;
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

    const draftId = this.allocateDraftId();
    const session = new LiveReplySession({
      replyToMessageId: message.message_id,
      draftId,
      typingIntervalMs: this.typingIntervalMs,
      draftThrottleMs: this.draftThrottleMs,
      editThrottleMs: this.editThrottleMs,
      sendTyping: () => this.sendTypingAction(),
      sendDraft: (id, text) => this.sendMessageDraft(id, text),
      sendNewMessage: (text, replyTo) => this.sendReply(text, replyTo),
      editExistingMessage: (messageId, text) => this.editReply(messageId, text),
    });

    session.startTypingLoop();
    try {
      const reply = await this.adminAgent.handleMessage(
        `admin:${this.adminChatId}`,
        message.text,
        session.createSink(),
      );
      await session.finalize(reply);
    } finally {
      session.dispose();
    }
  }

  private allocateDraftId(): number {
    const id = this.nextDraftId;
    this.nextDraftId = (this.nextDraftId % 2_000_000_000) + 1;
    return id;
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
            { command: 'status', description: '게이트웨이·채널 권한·대기열 상태 확인' },
            { command: 'usage', description: 'codex-gateway 한도·토큰 사용량 확인' },
            { command: 'failed', description: '발송 실패·대기 사건과 오류 원인 확인' },
            { command: 'retry', description: '발송 실패·대기 사건 즉시 재발송' },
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

  private async sendMessageDraft(
    draftId: number,
    markdownText: string,
  ): Promise<{ ok: boolean; unsupported?: boolean; retryAfterSec?: number }> {
    const html = markdownToTelegramHtml(markdownText);
    try {
      const res = await this.fetchFn(
        `https://api.telegram.org/bot${this.botToken}/sendMessageDraft`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            chat_id: this.adminChatId,
            draft_id: draftId,
            text: html,
            parse_mode: 'HTML',
          }),
          signal: AbortSignal.timeout(8000),
        },
      );

      if (res.ok) {
        return { ok: true };
      }

      if (res.status === 429) {
        const body = (await res.json().catch(() => ({}))) as {
          parameters?: { retry_after?: number };
        };
        return { ok: false, retryAfterSec: body.parameters?.retry_after ?? 2 };
      }

      if (res.status === 404) {
        return { ok: false, unsupported: true };
      }

      const plainRes = await this.fetchFn(
        `https://api.telegram.org/bot${this.botToken}/sendMessageDraft`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            chat_id: this.adminChatId,
            draft_id: draftId,
            text: markdownText,
          }),
          signal: AbortSignal.timeout(8000),
        },
      );

      if (plainRes.ok) {
        return { ok: true };
      }

      return { ok: false, unsupported: true };
    } catch {
      return { ok: false };
    }
  }

  private async sendReply(markdownText: string, replyToMessageId: number): Promise<number> {
    const html = markdownToTelegramHtml(markdownText);
    const basePayload = {
      chat_id: this.adminChatId,
      link_preview_options: { is_disabled: true },
      reply_parameters: {
        message_id: replyToMessageId,
        allow_sending_without_reply: true,
      },
    };

    let res = await this.fetchFn(`https://api.telegram.org/bot${this.botToken}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...basePayload,
        text: html,
        parse_mode: 'HTML',
      }),
      signal: AbortSignal.timeout(10_000),
    });

    if (res.status === 400) {
      res = await this.fetchFn(`https://api.telegram.org/bot${this.botToken}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ...basePayload,
          text: markdownText,
        }),
        signal: AbortSignal.timeout(10_000),
      });
    }

    if (!res.ok) {
      throw new Error(`Telegram admin reply failed with HTTP ${res.status}`);
    }

    const payload = (await res.json()) as { result?: { message_id?: number } };
    return payload.result?.message_id ?? 0;
  }

  private async editReply(
    messageId: number,
    markdownText: string,
  ): Promise<{ ok: boolean; retryAfterSec?: number }> {
    const html = markdownToTelegramHtml(markdownText);
    try {
      let res = await this.fetchFn(
        `https://api.telegram.org/bot${this.botToken}/editMessageText`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            chat_id: this.adminChatId,
            message_id: messageId,
            text: html,
            parse_mode: 'HTML',
            link_preview_options: { is_disabled: true },
          }),
          signal: AbortSignal.timeout(10_000),
        },
      );

      if (res.status === 400) {
        res = await this.fetchFn(
          `https://api.telegram.org/bot${this.botToken}/editMessageText`,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              chat_id: this.adminChatId,
              message_id: messageId,
              text: markdownText,
              link_preview_options: { is_disabled: true },
            }),
            signal: AbortSignal.timeout(10_000),
          },
        );
      }

      if (res.ok) {
        return { ok: true };
      }

      if (res.status === 429) {
        const body = (await res.json().catch(() => ({}))) as {
          parameters?: { retry_after?: number };
        };
        return {
          ok: false,
          retryAfterSec: body.parameters?.retry_after ?? 2,
        };
      }

      return { ok: false };
    } catch {
      return { ok: false };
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
