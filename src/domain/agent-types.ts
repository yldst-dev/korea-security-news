import type { DeliveryLogRecord, TokenUsage } from './entities.js';

export type MemoryFileKey = 'SOUL' | 'USER' | 'MEMORY';

export interface MemorySnapshot {
  readonly soul: string;
  readonly user: string;
  readonly memory: string;
}

export interface AgentChatMessage {
  readonly role: 'user' | 'assistant';
  readonly content: string;
  readonly createdAt: string;
}

export interface ResponsesToolDefinition {
  readonly type: 'function';
  readonly name: string;
  readonly description: string;
  readonly parameters: Record<string, unknown>;
}

export interface ResponsesFunctionCall {
  readonly callId: string;
  readonly name: string;
  readonly argumentsJson: string;
}

export type ResponsesInputItem =
  | { readonly role: 'user' | 'assistant'; readonly content: string }
  | {
      readonly type: 'function_call';
      readonly call_id: string;
      readonly name: string;
      readonly arguments: string;
    }
  | {
      readonly type: 'function_call_output';
      readonly call_id: string;
      readonly output: string;
    };

export interface AgentTurnResponse {
  readonly text: string;
  readonly toolCalls: readonly ResponsesFunctionCall[];
  readonly usage?: TokenUsage | null;
}

export interface AgentProgressSink {
  onStatus(statusText: string): void;
  onTextDelta(accumulatedText: string): void;
}

export interface IncidentDetailRecord {
  readonly id: number;
  readonly headline: string;
  readonly summaryLines: readonly string[];
  readonly region: string;
  readonly category: string;
  readonly severity: number;
  readonly verification: string;
  readonly primaryCve: string | null;
  readonly cves: readonly string[];
  readonly tags: readonly string[];
  readonly dispatchState: string;
  readonly deliveryAttempts: number;
  readonly nextRetryAt: string | null;
  readonly lastDeliveryError: string | null;
  readonly telegramMessageId: number | null;
  readonly firstSeenAt: string;
  readonly lastUpdatedAt: string;
  readonly articles: readonly {
    readonly sourceName: string;
    readonly title: string;
    readonly canonicalUrl: string;
    readonly bodySnippet: string;
    readonly publishedAt: string;
  }[];
  readonly deliveryLogs: readonly DeliveryLogRecord[];
}
