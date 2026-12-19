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
