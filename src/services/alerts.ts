/**
 * Alert Rule Evaluation Engine & Outbound Webhook Dispatcher
 * (datapup-plan.txt Sections 6 & 7).
 */
import { decryptSecret, signHmacSha256 } from '../crypto/tokenCrypto';
import { mapAlertRule } from '../db/mappers';
import type { AlertRule, AlertSeverity, Env, WebhookFormat } from '../types';
import { nowIso, safeJsonParse, validateWebhookUrl } from '../utils/validation';
import { getTopRecentErrorForApp } from './logs';

const SEVERITY_RANK: Record<AlertSeverity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export interface AlertEvaluationResult {
  rules_evaluated: number;
  alerts_opened: number;
  alerts_resolved: number;
  webhooks_sent: number;
}

interface CandidateFinding {
  appId: string | null;
  resourceType: string;
  resourceId: string;
  breached: boolean;
  metricValue: number;
  summary: string;
  details: Record<string, unknown>;
}

interface RawMetric {
  app_id: string;
  resource_type: string;
  resource_id: string;
  metric_name: string;
  bucket_ts: number;
  metric_value: number;
}

/**
 * Checks whether every consecutive minute bucket in `[endBucket - (windowMin-1)*60, endBucket]`
 * exists and meets `predicate`.
 */
function checkConsecutiveMinutes(
  byBucket: Map<number, Record<string, number>>,
  windowMinutes: number,
  predicate: (metrics: Record<string, number>) => { ok: boolean; value: number }
): { breached: boolean; latestValue: number } {
  const buckets = Array.from(byBucket.keys()).sort((a, b) => a - b);
  if (buckets.length < windowMinutes) {
    return { breached: false, latestValue: 0 };
  }
  const tail = buckets.slice(-windowMinutes);
  // Require strictly consecutive 60s buckets
  for (let i = 1; i < tail.length; i++) {
    if (tail[i] - tail[i - 1] !== 60) {
      return { breached: false, latestValue: 0 };
    }
  }
  let latestValue = 0;
  for (const ts of tail) {
    const check = predicate(byBucket.get(ts)!);
    latestValue = check.value;
    if (!check.ok) {
      return { breached: false, latestValue };
    }
  }
  return { breached: true, latestValue };
}

function groupByResourceAndBucket(
  rows: RawMetric[]
): Map<string, { appId: string; buckets: Map<number, Record<string, number>> }> {
  const map = new Map<string, { appId: string; buckets: Map<number, Record<string, number>> }>();
  for (const r of rows) {
    let entry = map.get(r.resource_id);
    if (!entry) {
      entry = { appId: r.app_id, buckets: new Map() };
      map.set(r.resource_id, entry);
    }
    let m = entry.buckets.get(r.bucket_ts);
    if (!m) {
      m = {};
      entry.buckets.set(r.bucket_ts, m);
    }
    m[r.metric_name] = (m[r.metric_name] ?? 0) + r.metric_value;
  }
  return map;
}

async function evaluateSingleRule(
  db: D1Database,
  rule: AlertRule,
  cfAccountRecordId: string,
  nowSec: number
): Promise<CandidateFinding[]> {
  const findings: CandidateFinding[] = [];
  const appFilter = rule.app_id ? ' AND app_id = ?' : '';
  const baseBinds = rule.app_id
    ? [rule.organization_id, cfAccountRecordId, rule.app_id]
    : [rule.organization_id, cfAccountRecordId];

  if (rule.rule_key === 'worker_error_spike') {
    const windowMin = Math.max(1, rule.window_minutes);
    const minReqs = Number(rule.config.min_requests ?? 1);
    const since = nowSec - (windowMin + 5) * 60;
    const { results } = await db
      .prepare(
        `SELECT app_id, resource_type, resource_id, metric_name, bucket_ts, metric_value
         FROM metric_points
         WHERE organization_id = ? AND cf_account_record_id = ?${appFilter}
           AND resource_type = 'worker' AND metric_name IN ('requests', 'errors')
           AND bucket_ts >= ?`
      )
      .bind(...baseBinds, since)
      .all<RawMetric>();

    for (const [resourceId, { appId, buckets }] of groupByResourceAndBucket(results)) {
      const res = checkConsecutiveMinutes(buckets, windowMin, (m) => {
        const reqs = m.requests ?? 0;
        const errs = m.errors ?? 0;
        const pct = reqs > 0 ? (errs / reqs) * 100 : 0;
        return { ok: reqs >= minReqs && pct > rule.threshold_value, value: Number(pct.toFixed(2)) };
      });
      let summary = `Worker "${resourceId}" error rate ${res.latestValue}% exceeded ${rule.threshold_value}% for ${windowMin} consecutive minutes`;
      const details: Record<string, unknown> = { window_minutes: windowMin, error_rate_pct: res.latestValue };
      if (res.breached) {
        const topErr = await getTopRecentErrorForApp(db, rule.organization_id, appId, nowSec);
        if (topErr) {
          summary += ` — Top error: ${topErr.message.slice(0, 160)} (${topErr.occurrence_count}x)`;
          details.top_error_message = topErr.message;
          details.top_error_count = topErr.occurrence_count;
          if (topErr.outcome) details.top_error_outcome = topErr.outcome;
        }
      }
      findings.push({
        appId,
        resourceType: 'worker',
        resourceId,
        breached: res.breached,
        metricValue: res.latestValue,
        summary,
        details,
      });
    }
  } else if (rule.rule_key === 'static_asset_404_surge') {
    const windowMin = Math.max(1, rule.window_minutes);
    const minReqs = Number(rule.config.min_requests ?? 1);
    const since = nowSec - (windowMin + 5) * 60;
    const { results } = await db
      .prepare(
        `SELECT app_id, resource_type, resource_id, metric_name, bucket_ts, metric_value
         FROM metric_points
         WHERE organization_id = ? AND cf_account_record_id = ?${appFilter}
           AND resource_type = 'zone' AND metric_name IN ('http_requests', 'http_404')
           AND bucket_ts >= ?`
      )
      .bind(...baseBinds, since)
      .all<RawMetric>();

    for (const [resourceId, { appId, buckets }] of groupByResourceAndBucket(results)) {
      const res = checkConsecutiveMinutes(buckets, windowMin, (m) => {
        const total = m.http_requests ?? 0;
        const n404 = m.http_404 ?? 0;
        const pct = total > 0 ? (n404 / total) * 100 : 0;
        return { ok: total >= minReqs && pct > rule.threshold_value, value: Number(pct.toFixed(2)) };
      });
      findings.push({
        appId,
        resourceType: 'zone',
        resourceId,
        breached: res.breached,
        metricValue: res.latestValue,
        summary: `Zone "${resourceId}" 404 ratio ${res.latestValue}% exceeded ${rule.threshold_value}% for ${windowMin} consecutive minutes`,
        details: { window_minutes: windowMin, status_404_pct: res.latestValue },
      });
    }
  } else if (rule.rule_key === 'd1_scan_inefficiency') {
    const windowMin = Math.max(1, rule.window_minutes);
    const minQueries = Number(rule.config.min_queries ?? 1);
    const since = nowSec - (windowMin + 5) * 60;
    const { results } = await db
      .prepare(
        `SELECT app_id, resource_type, resource_id, metric_name, bucket_ts, metric_value
         FROM metric_points
         WHERE organization_id = ? AND cf_account_record_id = ?${appFilter}
           AND resource_type = 'd1' AND metric_name IN ('rows_read', 'read_queries')
           AND bucket_ts >= ?`
      )
      .bind(...baseBinds, since)
      .all<RawMetric>();

    for (const [resourceId, { appId, buckets }] of groupByResourceAndBucket(results)) {
      const res = checkConsecutiveMinutes(buckets, windowMin, (m) => {
        const queries = m.read_queries ?? 0;
        const rows = m.rows_read ?? 0;
        const ratio = queries > 0 ? rows / queries : 0;
        return {
          ok: queries >= minQueries && ratio > rule.threshold_value,
          value: Number(ratio.toFixed(1)),
        };
      });
      findings.push({
        appId,
        resourceType: 'd1',
        resourceId,
        breached: res.breached,
        metricValue: res.latestValue,
        summary: `D1 database "${resourceId}" scanning ${res.latestValue} rows/query (> ${rule.threshold_value}) for ${windowMin} consecutive minutes`,
        details: { window_minutes: windowMin, rows_per_query: res.latestValue },
      });
    }
  } else if (rule.rule_key === 'd1_storage_warning') {
    const tierLimit = Number(rule.config.tier_limit_bytes ?? 10 * 1024 * 1024 * 1024);
    const drAppFilter = rule.app_id ? ' AND dr.app_id = ?' : '';
    const { results } = await db
      .prepare(
        `SELECT dr.app_id, dr.resource_type, dr.resource_id,
                (SELECT mp.metric_value
                 FROM metric_points mp
                 WHERE mp.cf_account_record_id = dr.cf_account_record_id
                   AND mp.resource_id = dr.resource_id
                   AND mp.metric_name = 'database_size_bytes'
                 ORDER BY mp.bucket_ts DESC
                 LIMIT 1) AS metric_value
         FROM discovered_resources dr
         WHERE dr.organization_id = ? AND dr.cf_account_record_id = ?${drAppFilter}
           AND dr.resource_type = 'd1' AND dr.status = 'active'`
      )
      .bind(...baseBinds)
      .all<{ app_id: string | null; resource_type: string; resource_id: string; metric_value: number | null }>();

    for (const row of results) {
      if (row.metric_value === null || row.metric_value === undefined) continue;
      const pct = tierLimit > 0 ? Number(((row.metric_value / tierLimit) * 100).toFixed(2)) : 0;
      findings.push({
        appId: row.app_id,
        resourceType: 'd1',
        resourceId: row.resource_id,
        breached: pct > rule.threshold_value,
        metricValue: pct,
        summary: `D1 database "${row.resource_id}" storage at ${pct}% of tier limit (> ${rule.threshold_value}%)`,
        details: { database_size_bytes: row.metric_value, tier_limit_bytes: tierLimit, storage_pct: pct },
      });
    }
  } else if (rule.rule_key === 'r2_storage_threshold') {
    const drAppFilter = rule.app_id ? ' AND dr.app_id = ?' : '';
    const { results } = await db
      .prepare(
        `SELECT dr.app_id, dr.resource_type, dr.resource_id,
                (SELECT mp.metric_value
                 FROM metric_points mp
                 WHERE mp.cf_account_record_id = dr.cf_account_record_id
                   AND mp.resource_id = dr.resource_id
                   AND mp.metric_name = 'r2_payload_bytes'
                 ORDER BY mp.bucket_ts DESC
                 LIMIT 1) AS metric_value
         FROM discovered_resources dr
         WHERE dr.organization_id = ? AND dr.cf_account_record_id = ?${drAppFilter}
           AND dr.resource_type = 'r2' AND dr.status = 'active'`
      )
      .bind(...baseBinds)
      .all<{ app_id: string | null; resource_type: string; resource_id: string; metric_value: number | null }>();

    for (const row of results) {
      if (row.metric_value === null || row.metric_value === undefined) continue;
      findings.push({
        appId: row.app_id,
        resourceType: 'r2',
        resourceId: row.resource_id,
        breached: row.metric_value > rule.threshold_value,
        metricValue: row.metric_value,
        summary: `R2 bucket "${row.resource_id}" size (${(row.metric_value / 1e9).toFixed(2)} GB) exceeded soft quota (${(rule.threshold_value / 1e9).toFixed(2)} GB)`,
        details: { payload_bytes: row.metric_value, quota_bytes: rule.threshold_value },
      });
    }
  } else if (rule.rule_key === 'do_memory_leak_creep') {
    const hours = Math.max(2, Math.round(rule.threshold_value));
    const minIncreasePct = Math.max(0, Number(rule.config.min_increase_pct ?? 5));
    const since = nowSec - (hours + 1) * 3600;
    const { results } = await db
      .prepare(
        `SELECT app_id, resource_type, resource_id, metric_name, bucket_ts, metric_value
         FROM metric_points
         WHERE organization_id = ? AND cf_account_record_id = ?${appFilter}
           AND resource_type = 'durable_object' AND metric_name = 'memory_p99_bytes'
           AND bucket_ts >= ?
         ORDER BY bucket_ts ASC`
      )
      .bind(...baseBinds, since)
      .all<RawMetric>();

    const byNs = new Map<string, { appId: string; hourlyMax: Map<number, number> }>();
    for (const r of results) {
      const hourBucket = Math.floor(r.bucket_ts / 3600) * 3600;
      let entry = byNs.get(r.resource_id);
      if (!entry) {
        entry = { appId: r.app_id, hourlyMax: new Map() };
        byNs.set(r.resource_id, entry);
      }
      const prev = entry.hourlyMax.get(hourBucket) ?? 0;
      if (r.metric_value > prev) entry.hourlyMax.set(hourBucket, r.metric_value);
    }

    for (const [resourceId, { appId, hourlyMax }] of byNs) {
      const sortedHours = Array.from(hourlyMax.keys()).sort((a, b) => a - b);
      let breached = false;
      let latest = 0;
      let increasePct = 0;
      if (sortedHours.length >= hours) {
        const tail = sortedHours.slice(-hours);
        const vals = tail.map((h) => hourlyMax.get(h)!);
        latest = vals[vals.length - 1];
        const first = vals[0];
        let strictlyIncreasing = true;
        for (let i = 1; i < vals.length; i++) {
          if (tail[i] - tail[i - 1] !== 3600 || vals[i] <= vals[i - 1]) {
            strictlyIncreasing = false;
            break;
          }
        }
        increasePct = first > 0 ? ((latest - first) / first) * 100 : latest > 0 ? 100 : 0;
        breached = strictlyIncreasing && increasePct >= minIncreasePct;
      }
      findings.push({
        appId,
        resourceType: 'durable_object',
        resourceId,
        breached,
        metricValue: latest,
        summary: `Durable Object "${resourceId}" P99 memory monotonically increased ${increasePct.toFixed(1)}% over ${hours} consecutive hours (now ${(latest / (1024 * 1024)).toFixed(1)} MiB)`,
        details: {
          consecutive_hours: hours,
          latest_memory_p99_bytes: latest,
          increase_pct: Number(increasePct.toFixed(1)),
        },
      });
    }
  } else if (rule.rule_key === 'ai_burn_exceeded') {
    const windowMin = Math.max(1, rule.window_minutes);
    const since = nowSec - windowMin * 60;
    const { results } = await db
      .prepare(
        `SELECT app_id, SUM(metric_value) AS total_neurons
         FROM metric_points
         WHERE organization_id = ? AND cf_account_record_id = ?${appFilter}
           AND resource_type = 'ai' AND metric_name = 'neurons'
           AND bucket_ts >= ?
         GROUP BY app_id`
      )
      .bind(...baseBinds, since)
      .all<{ app_id: string; total_neurons: number }>();

    for (const row of results) {
      const total = Number(row.total_neurons ?? 0);
      findings.push({
        appId: row.app_id,
        resourceType: 'ai',
        resourceId: `ai:${row.app_id}`,
        breached: total > rule.threshold_value,
        metricValue: total,
        summary: `Workers AI consumed ${Math.round(total).toLocaleString()} Neurons over ${windowMin}m (budget: ${rule.threshold_value.toLocaleString()})`,
        details: { window_minutes: windowMin, neurons: total },
      });
    }
  }

  return findings;
}

export function formatWebhookBody(
  format: WebhookFormat,
  payload: {
    event_type: 'alert.firing' | 'alert.resolved' | 'webhook.test';
    severity: AlertSeverity;
    rule_name: string;
    summary: string;
    resource_type?: string;
    resource_id?: string;
    metric_value?: number;
    threshold_value?: number;
    triggered_at: string;
  }
): string {
  if (format === 'slack') {
    const emoji =
      payload.event_type === 'alert.resolved'
        ? ':white_check_mark:'
        : payload.severity === 'critical'
          ? ':rotating_light:'
          : ':warning:';
    return JSON.stringify({
      text: `${emoji} *[Datapup ${payload.severity.toUpperCase()}]* ${payload.rule_name}\n${payload.summary}`,
      attachments: [
        {
          color:
            payload.event_type === 'alert.resolved'
              ? '#16a34a'
              : payload.severity === 'critical'
                ? '#dc2626'
                : '#ea580c',
          fields: [
            { title: 'Event', value: payload.event_type, short: true },
            { title: 'Severity', value: payload.severity, short: true },
            ...(payload.resource_id
              ? [{ title: 'Resource', value: `${payload.resource_type || ''}:${payload.resource_id}`, short: true }]
              : []),
            ...(payload.metric_value !== undefined
              ? [{ title: 'Value / Threshold', value: `${payload.metric_value} / ${payload.threshold_value}`, short: true }]
              : []),
          ],
          ts: Math.floor(Date.parse(payload.triggered_at) / 1000),
        },
      ],
    });
  }

  if (format === 'discord') {
    const color =
      payload.event_type === 'alert.resolved'
        ? 0x16a34a
        : payload.severity === 'critical'
          ? 0xdc2626
          : 0xea580c;
    return JSON.stringify({
      content: `**[Datapup ${payload.severity.toUpperCase()}]** ${payload.rule_name}`,
      embeds: [
        {
          title: payload.rule_name,
          description: payload.summary,
          color,
          timestamp: payload.triggered_at,
          fields: [
            { name: 'Event', value: payload.event_type, inline: true },
            { name: 'Severity', value: payload.severity, inline: true },
            ...(payload.resource_id
              ? [{ name: 'Resource', value: `${payload.resource_type || ''}:${payload.resource_id}`, inline: true }]
              : []),
          ],
        },
      ],
    });
  }

  return JSON.stringify({
    source: 'datapup.io',
    ...payload,
  });
}

export async function dispatchWebhook(
  db: D1Database,
  env: Env,
  webhookRow: Record<string, unknown>,
  payload: Parameters<typeof formatWebhookBody>[1],
  fetchFn?: typeof fetch
): Promise<{ ok: boolean; status: number; error?: string }> {
  const format = (String(webhookRow.format || 'generic') as WebhookFormat);
  const url = String(webhookRow.url);
  const now = nowIso();

  // Defense-in-depth SSRF check at dispatch time
  const urlErr = validateWebhookUrl(url);
  if (urlErr) {
    await db
      .prepare(
        `UPDATE webhooks SET last_status_code = 0, last_error = ?, last_triggered_at = ?, updated_at = ? WHERE id = ?`
      )
      .bind(urlErr, now, now, String(webhookRow.id))
      .run();
    return { ok: false, status: 0, error: urlErr };
  }

  const body = formatWebhookBody(format, payload);
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'User-Agent': 'Datapup-Webhook/1.0',
  };

  // Fail closed when signing secret is configured but cannot be decrypted
  if (webhookRow.secret_encrypted && webhookRow.secret_iv) {
    try {
      const secret = await decryptSecret(
        String(webhookRow.secret_encrypted),
        String(webhookRow.secret_iv),
        env.TOKEN_ENCRYPTION_KEY
      );
      const sig = await signHmacSha256(body, secret);
      headers['X-Datapup-Signature'] = `sha256=${sig}`;
    } catch {
      const msg = 'failed to decrypt webhook signing secret';
      await db
        .prepare(
          `UPDATE webhooks SET last_status_code = 0, last_error = ?, last_triggered_at = ?, updated_at = ? WHERE id = ?`
        )
        .bind(msg, now, now, String(webhookRow.id))
        .run();
      return { ok: false, status: 0, error: msg };
    }
  }

  try {
    const reqInit: RequestInit = {
      method: 'POST',
      headers,
      body,
      redirect: 'manual',
    };
    if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
      reqInit.signal = AbortSignal.timeout(5000);
    }
    const res = await (fetchFn ? fetchFn(url, reqInit) : fetch(url, reqInit));
    const errText = res.ok ? null : `HTTP ${res.status}`;
    await db
      .prepare(
        `UPDATE webhooks SET last_status_code = ?, last_error = ?, last_triggered_at = ?, updated_at = ? WHERE id = ?`
      )
      .bind(res.status, errText, now, now, String(webhookRow.id))
      .run();
    return { ok: res.ok, status: res.status, error: errText || undefined };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'webhook delivery failed';
    await db
      .prepare(
        `UPDATE webhooks SET last_status_code = 0, last_error = ?, last_triggered_at = ?, updated_at = ? WHERE id = ?`
      )
      .bind(msg, now, now, String(webhookRow.id))
      .run();
    return { ok: false, status: 0, error: msg };
  }
}

export async function evaluateAccountAlerts(
  db: D1Database,
  env: Env,
  organizationId: string,
  cfAccountRecordId: string,
  opts: { nowSec?: number; fetchFn?: typeof fetch } = {}
): Promise<AlertEvaluationResult> {
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const fetchFn = opts.fetchFn;

  const [rulesRes, webhooksRes] = await Promise.all([
    db
      .prepare(
        `SELECT * FROM alert_rules
         WHERE organization_id = ? AND is_enabled = 1
           AND (cf_account_record_id IS NULL OR cf_account_record_id = ?)`
      )
      .bind(organizationId, cfAccountRecordId)
      .all<Record<string, unknown>>(),
    db
      .prepare(
        `SELECT * FROM webhooks WHERE organization_id = ? AND is_enabled = 1`
      )
      .bind(organizationId)
      .all<Record<string, unknown>>(),
  ]);

  const rules = rulesRes.results.map(mapAlertRule);
  const webhooks = webhooksRes.results;

  let opened = 0;
  let resolved = 0;
  let webhooksSent = 0;

  for (const rule of rules) {
    const findings = await evaluateSingleRule(db, rule, cfAccountRecordId, nowSec);
    const now = nowIso();
    const seenResourceIds = new Set<string>();

    for (const f of findings) {
      seenResourceIds.add(f.resourceId);
      const openEvent = await db
        .prepare(
          `SELECT id, status FROM alert_events
           WHERE rule_id = ? AND cf_account_record_id = ? AND resource_id = ?
             AND status IN ('firing', 'acknowledged')
           LIMIT 1`
        )
        .bind(rule.id, cfAccountRecordId, f.resourceId)
        .first<{ id: string; status: string }>();

      if (f.breached) {
        if (!openEvent) {
          const eventId = crypto.randomUUID();
          await db
            .prepare(
              `INSERT INTO alert_events (
                 id, organization_id, cf_account_record_id, app_id, rule_id, rule_key,
                 resource_type, resource_id, severity, status, summary, details_json,
                 metric_value, threshold_value, triggered_at, last_notified_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'firing', ?, ?, ?, ?, ?, ?)`
            )
            .bind(
              eventId,
              organizationId,
              cfAccountRecordId,
              f.appId,
              rule.id,
              rule.rule_key,
              f.resourceType,
              f.resourceId,
              rule.severity,
              f.summary,
              JSON.stringify(f.details),
              f.metricValue,
              rule.threshold_value,
              now,
              webhooks.length > 0 ? now : null
            )
            .run();
          opened++;

          for (const wh of webhooks) {
            const minSev = String(wh.min_severity || 'medium') as AlertSeverity;
            if (SEVERITY_RANK[rule.severity] >= SEVERITY_RANK[minSev]) {
              await dispatchWebhook(
                db,
                env,
                wh,
                {
                  event_type: 'alert.firing',
                  severity: rule.severity,
                  rule_name: rule.name,
                  summary: f.summary,
                  resource_type: f.resourceType,
                  resource_id: f.resourceId,
                  metric_value: f.metricValue,
                  threshold_value: rule.threshold_value,
                  triggered_at: now,
                },
                fetchFn
              );
              webhooksSent++;
            }
          }
        } else {
          await db
            .prepare(
              `UPDATE alert_events SET metric_value = ?, summary = ?, details_json = ? WHERE id = ?`
            )
            .bind(f.metricValue, f.summary, JSON.stringify(f.details), openEvent.id)
            .run();
        }
      } else if (openEvent) {
        await db
          .prepare(
            `UPDATE alert_events SET status = 'resolved', resolved_at = ? WHERE id = ?`
          )
          .bind(now, openEvent.id)
          .run();
        resolved++;

        for (const wh of webhooks) {
          const minSev = String(wh.min_severity || 'medium') as AlertSeverity;
          if (SEVERITY_RANK[rule.severity] >= SEVERITY_RANK[minSev]) {
            await dispatchWebhook(
              db,
              env,
              wh,
              {
                event_type: 'alert.resolved',
                severity: rule.severity,
                rule_name: rule.name,
                summary: `Resolved: ${rule.name} on ${f.resourceId}`,
                resource_type: f.resourceType,
                resource_id: f.resourceId,
                metric_value: f.metricValue,
                threshold_value: rule.threshold_value,
                triggered_at: now,
              },
              fetchFn
            );
            webhooksSent++;
          }
        }
      }
    }

    // Auto-resolve stale open alerts for this rule when traffic/metrics stopped arriving
    const { results: remainingOpen } = await db
      .prepare(
        `SELECT id, resource_type, resource_id FROM alert_events
         WHERE rule_id = ? AND cf_account_record_id = ? AND status IN ('firing', 'acknowledged')`
      )
      .bind(rule.id, cfAccountRecordId)
      .all<{ id: string; resource_type: string; resource_id: string }>();

    for (const stale of remainingOpen) {
      if (seenResourceIds.has(stale.resource_id)) continue;
      await db
        .prepare(`UPDATE alert_events SET status = 'resolved', resolved_at = ? WHERE id = ?`)
        .bind(now, stale.id)
        .run();
      resolved++;

      for (const wh of webhooks) {
        const minSev = String(wh.min_severity || 'medium') as AlertSeverity;
        if (SEVERITY_RANK[rule.severity] >= SEVERITY_RANK[minSev]) {
          await dispatchWebhook(
            db,
            env,
            wh,
            {
              event_type: 'alert.resolved',
              severity: rule.severity,
              rule_name: rule.name,
              summary: `Resolved: ${rule.name} on ${stale.resource_id} (no active breach in window)`,
              resource_type: stale.resource_type,
              resource_id: stale.resource_id,
              metric_value: 0,
              threshold_value: rule.threshold_value,
              triggered_at: now,
            },
            fetchFn
          );
          webhooksSent++;
        }
      }
    }
  }

  // Auto-resolve open alerts belonging to rules that have since been disabled
  const disabledNow = nowIso();
  const { results: disabledOpen } = await db
    .prepare(
      `SELECT ae.id
       FROM alert_events ae
       JOIN alert_rules ar ON ar.id = ae.rule_id
       WHERE ae.organization_id = ? AND ae.cf_account_record_id = ?
         AND ae.status IN ('firing', 'acknowledged') AND ar.is_enabled = 0`
    )
    .bind(organizationId, cfAccountRecordId)
    .all<{ id: string }>();

  for (const row of disabledOpen) {
    await db
      .prepare(`UPDATE alert_events SET status = 'resolved', resolved_at = ? WHERE id = ?`)
      .bind(disabledNow, row.id)
      .run();
    resolved++;
  }

  return {
    rules_evaluated: rules.length,
    alerts_opened: opened,
    alerts_resolved: resolved,
    webhooks_sent: webhooksSent,
  };
}
