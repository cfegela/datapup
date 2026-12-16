import { Hono } from 'hono';
import type { AppContext } from '../types';

export const healthRoutes = new Hono<AppContext>();

healthRoutes.get('/health', async (c) => {
  try {
    await c.env.DB.prepare('SELECT 1').first();
    return c.json({ status: 'ok', database: 'connected' }, 200);
  } catch {
    return c.json({ status: 'error', database: 'disconnected' }, 503);
  }
});
