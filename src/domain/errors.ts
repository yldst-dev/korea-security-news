export class GatewayAuthError extends Error {
  readonly statusCode: number;

  constructor(message: string, statusCode: number) {
    super(message);
    this.name = 'GatewayAuthError';
    this.statusCode = statusCode;
  }
}

export class GatewayTemporaryError extends Error {
  readonly statusCode: number | null;

  constructor(message: string, statusCode: number | null = null) {
    super(message);
    this.name = 'GatewayTemporaryError';
    this.statusCode = statusCode;
  }
}

export class TelegramDeliveryError extends Error {
  readonly statusCode: number | null;
  readonly description: string;
  readonly retryable: boolean;
  readonly channelWide: boolean;
  readonly retryAfterMs: number | null;

  constructor(params: {
    readonly message: string;
    readonly statusCode?: number | null;
    readonly description?: string;
    readonly retryable: boolean;
    readonly channelWide: boolean;
    readonly retryAfterMs?: number | null;
  }) {
    super(params.message);
    this.name = 'TelegramDeliveryError';
    this.statusCode = params.statusCode ?? null;
    this.description = params.description ?? params.message;
    this.retryable = params.retryable;
    this.channelWide = params.channelWide;
    this.retryAfterMs = params.retryAfterMs ?? null;
  }
}
