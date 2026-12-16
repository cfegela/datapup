import { Hono } from 'hono';
import { logger } from 'hono/logger';
import {
  requestIdMiddleware,
  requestSizeLimitMiddleware,
  securityHeadersMiddleware,
} from './middleware/security';
import { accountRoutes } from './routes/accounts';
import { alertRoutes } from './routes/alerts';
import { applicationRoutes } from './routes/applications';
import { authRoutes } from './routes/auth';
import { healthRoutes } from './routes/health';
import { organizationRoutes } from './routes/organization';
import { systemRoutes } from './routes/system';
import { webhookRoutes } from './routes/webhooks';
import { evaluateAccountAlerts } from './services/alerts';
import { runScheduledTasks } from './services/poller';
import type { AppContext, Env } from './types';

export const app = new Hono<AppContext>();

// Canonical redirect from www.datapup.io -> datapup.io
app.use('*', async (c, next) => {
  const url = new URL(c.req.url);
  if (url.hostname === 'www.datapup.io') {
    url.hostname = 'datapup.io';
    return c.redirect(url.toString(), 301);
  }
  await next();
});

// Global middleware
app.use('*', requestIdMiddleware);
app.use('*', logger());
app.use('*', requestSizeLimitMiddleware);
app.use('*', securityHeadersMiddleware);

// Health check
app.route('/', healthRoutes);

// API v1 routes
const api = new Hono<AppContext>();
api.route('/auth', authRoutes);
api.route('/accounts', accountRoutes);
api.route('/applications', applicationRoutes);
api.route('/alerts', alertRoutes);
api.route('/webhooks', webhookRoutes);
api.route('/organization', organizationRoutes);
api.route('/system', systemRoutes);

app.route('/api/v1', api);

// 404 for unknown API routes
app.all('/api/*', (c) => c.json({ error: 'not found' }, 404));

// Global error handler
app.onError((err, c) => {
  console.error(
    JSON.stringify({
      type: 'unhandled_error',
      request_id: c.get('requestId'),
      message: err.message,
      stack: c.env.ENVIRONMENT === 'production' ? undefined : err.stack,
    })
  );
  return c.json({ error: 'internal server error' }, 500);
});

// Fallback to Cloudflare Static Assets for non-API requests
app.all('*', async (c) => {
  if (c.env.ASSETS) {
    return c.env.ASSETS.fetch(c.req.raw);
  }
  return c.json({ error: 'not found' }, 404);
});

export default {
  fetch: app.fetch,
  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    // Temporary synthetic test error every 5 minutes for verifying Live Workers Logs & error grouping.
    if (controller.cron === '*/1 * * * *' && Math.floor(controller.scheduledTime / 60_000) % 5 === 0) {
      console.error(
        `[datapup-test-error] Synthetic 5-minute test error for Live Logs verification (run ${crypto.randomUUID()})`
      );
    }
    ctx.waitUntil(runScheduledTasks(controller.cron, env, evaluateAccountAlerts));
  },
};
