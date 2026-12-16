import type { MiddlewareHandler } from 'hono';
import type { AppContext } from '../types';

const MAX_BODY_BYTES = 1 * 1024 * 1024; // 1MB

export const requestIdMiddleware: MiddlewareHandler<AppContext> = async (c, next) => {
  const reqId = c.req.header('x-request-id') || crypto.randomUUID();
  c.set('requestId', reqId);
  await next();
  c.header('X-Request-ID', reqId);
};

export const securityHeadersMiddleware: MiddlewareHandler<AppContext> = async (c, next) => {
  await next();
  c.header('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  c.header('X-Frame-Options', 'DENY');
  c.header('X-Content-Type-Options', 'nosniff');
  c.header('Referrer-Policy', 'strict-origin-when-cross-origin');
  c.header('Strict-Transport-Security', 'max-age=31536000');
};

export const requestSizeLimitMiddleware: MiddlewareHandler<AppContext> = async (c, next) => {
  const contentLength = c.req.header('content-length');
  if (contentLength) {
    const bytes = Number.parseInt(contentLength, 10);
    if (!Number.isNaN(bytes) && bytes > MAX_BODY_BYTES) {
      return c.json({ error: 'request body too large' }, 413);
    }
  }
  await next();
};
