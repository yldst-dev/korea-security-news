import type { Logger } from '../../domain/ports.js';

function formatLog(level: string, message: string, meta?: Record<string, unknown>): string {
  const entry = {
    time: new Date().toISOString(),
    level,
    message,
    ...(meta ?? {}),
  };
  return JSON.stringify(entry);
}

export class ConsoleLogger implements Logger {
  info(message: string, meta?: Record<string, unknown>): void {
    console.log(formatLog('info', message, meta));
  }

  warn(message: string, meta?: Record<string, unknown>): void {
    console.warn(formatLog('warn', message, meta));
  }

  error(message: string, meta?: Record<string, unknown>): void {
    console.error(formatLog('error', message, meta));
  }
}
