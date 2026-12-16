import type { MiddlewareHandler } from 'hono';
import type { AppContext } from '../types';
import { getClientIp } from '../utils/logger';

export function rateLimit(opts: {
  limit: number;
  windowMs: number;
  countWhen?: (status: number) => boolean;
}): MiddlewareHandler<AppContext> {
  const hits = new Map<string, { count: number; resetAt: number }>();

  return async (c, next) => {
    const now = Date.now();
    const key = getClientIp(c.req.raw.headers);

    if (hits.size > 10_000) {
      for (const [k, v] of hits) if (v.resetAt <= now) hits.delete(k);
    }

    let entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      entry = { count: 0, resetAt: now + opts.windowMs };
      hits.set(key, entry);
    }

    if (entry.count >= opts.limit) {
      c.header('Retry-After', String(Math.ceil((entry.resetAt - now) / 1000)));
      return c.json({ error: 'too many requests, please try again later' }, 429);
    }

    await next();

    if (!opts.countWhen || opts.countWhen(c.res.status)) {
      entry.count++;
    }
  };
}
