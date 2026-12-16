/**
 * Dynamic Standardized Per-Application Dashboard JSON Generator
 * (datapup-plan.txt Sections 5 & 6).
 *
 * Implements conditional 5-row assembly based on bound resources & detected AI
 * activity, plus Sparse Window Resolution (zero-fill on successful polls with
 * zero traffic vs null-fill gaps on missing poll windows).
 */
import { mapApplication, mapResource } from '../db/mappers';
import type { Application, DiscoveredResource } from '../types';
import { safeJsonParse } from '../utils/validation';
import { getApplicationErrorGroups, type ErrorGroupSummary } from './logs';

export type TimeframeKey = '1h' | '6h' | '24h' | '7d';

interface TimeframeSpec {
  durationSec: number;
  fastStepSec: number;
  slowStepSec: number;
}

const TIMEFRAMES: Record<TimeframeKey, TimeframeSpec> = {
  '1h': { durationSec: 3600, fastStepSec: 60, slowStepSec: 900 },
  '6h': { durationSec: 6 * 3600, fastStepSec: 300, slowStepSec: 900 },
  '24h': { durationSec: 24 * 3600, fastStepSec: 900, slowStepSec: 900 },
  '7d': { durationSec: 7 * 24 * 3600, fastStepSec: 3600, slowStepSec: 3600 },
};

export function parseTimeframe(raw: string | undefined | null): TimeframeKey {
  if (raw === '6h' || raw === '24h' || raw === '7d') return raw;
  return '1h';
}

interface MetricRow {
  resource_type: string;
  resource_id: string;
  metric_name: string;
  bucket_ts: number;
  metric_value: number;
  tags_json: string | null;
}

/**
 * Generates bucket timestamps `[startBucket, ..., endBucket]` aligned to `stepSec`.
 */
export function buildTimeline(startSec: number, endSec: number, stepSec: number): number[] {
  const first = Math.floor(startSec / stepSec) * stepSec;
  const last = Math.floor(endSec / stepSec) * stepSec;
  const timeline: number[] = [];
  for (let ts = first; ts <= last; ts += stepSec) {
    timeline.push(ts);
  }
  return timeline;
}

/**
 * Sparse Window Resolution:
 * - Returns aggregated value if any metric point landed in the bucket.
 * - For count/traffic metrics (`zeroFill = true`): returns `0` if a successful
 *   poll ran for that bucket with zero traffic, or `null` if no poll ran (gap).
 * - For quantiles & storage gauges (`zeroFill = false`): returns `null` when
 *   no sample was observed in that bucket so latency/storage doesn't drop to 0.
 */
export function resolveSeries(
  timeline: number[],
  stepSec: number,
  rows: MetricRow[],
  polledBuckets: Set<number>,
  aggregation: 'sum' | 'max' | 'avg' = 'sum',
  zeroFill = true
): Array<number | null> {
  const bucketMap = new Map<number, { sum: number; max: number; count: number }>();

  for (const r of rows) {
    const aligned = Math.floor(r.bucket_ts / stepSec) * stepSec;
    let entry = bucketMap.get(aligned);
    if (!entry) {
      entry = { sum: 0, max: -Infinity, count: 0 };
      bucketMap.set(aligned, entry);
    }
    entry.sum += r.metric_value;
    if (r.metric_value > entry.max) entry.max = r.metric_value;
    entry.count += 1;
  }

  return timeline.map((ts) => {
    const entry = bucketMap.get(ts);
    if (entry && entry.count > 0) {
      if (aggregation === 'max') return entry.max;
      if (aggregation === 'avg') return entry.sum / entry.count;
      return entry.sum;
    }
    if (zeroFill && polledBuckets.has(ts)) {
      return 0;
    }
    return null;
  });
}

/**
 * Resolves point-in-time storage/count gauges (e.g., D1 DB size, R2 payload bytes,
 * R2 object count, DO stored bytes): takes the latest sample per `resource_id`
 * within each aligned bucket, then sums across distinct resources so wider
 * timeframes (e.g., 7d with 1h buckets over 15m polls) never 4x inflate gauges.
 */
export function resolveGaugeSeries(
  timeline: number[],
  stepSec: number,
  rows: MetricRow[]
): Array<number | null> {
  const bucketMap = new Map<number, Map<string, { ts: number; val: number }>>();

  for (const r of rows) {
    const aligned = Math.floor(r.bucket_ts / stepSec) * stepSec;
    let resMap = bucketMap.get(aligned);
    if (!resMap) {
      resMap = new Map();
      bucketMap.set(aligned, resMap);
    }
    const existing = resMap.get(r.resource_id);
    if (!existing || r.bucket_ts >= existing.ts) {
      resMap.set(r.resource_id, { ts: r.bucket_ts, val: r.metric_value });
    }
  }

  return timeline.map((ts) => {
    const resMap = bucketMap.get(ts);
    if (!resMap || resMap.size === 0) return null;
    let total = 0;
    for (const entry of resMap.values()) {
      total += entry.val;
    }
    return total;
  });
}

function alignPolledSet(rawTimestamps: number[], stepSec: number): Set<number> {
  const set = new Set<number>();
  for (const ts of rawTimestamps) {
    set.add(Math.floor(ts / stepSec) * stepSec);
  }
  return set;
}

function sumNonNull(values: Array<number | null>): number {
  let total = 0;
  for (const v of values) {
    if (typeof v === 'number' && Number.isFinite(v)) total += v;
  }
  return total;
}

function latestNonNull(values: Array<number | null>): number | null {
  for (let i = values.length - 1; i >= 0; i--) {
    const v = values[i];
    if (typeof v === 'number' && Number.isFinite(v)) return v;
  }
  return null;
}

export interface DashboardPayload {
  application: Application;
  timeframe: TimeframeKey;
  window: { start_ts: number; end_ts: number; fast_step_sec: number; slow_step_sec: number };
  resources: DiscoveredResource[];
  summary: {
    total_requests: number;
    total_errors: number;
    error_rate_pct: number;
    p99_cpu_ms: number | null;
    p99_wall_ms: number | null;
    total_subrequests: number;
    cache_hit_pct: number | null;
    firing_alerts: number;
  };
  panels: {
    core: {
      visible: true;
      timestamps: number[];
      traffic_and_errors: {
        requests: Array<number | null>;
        errors: Array<number | null>;
        error_rate_pct: Array<number | null>;
      };
      http_responses: {
        status_2xx: Array<number | null>;
        status_3xx: Array<number | null>;
        status_4xx: Array<number | null>;
        status_404: Array<number | null>;
        status_5xx: Array<number | null>;
        cache_hits: Array<number | null>;
      };
      latency: {
        cpu_p50_ms: Array<number | null>;
        cpu_p99_ms: Array<number | null>;
        wall_p50_ms: Array<number | null>;
        wall_p99_ms: Array<number | null>;
      };
      subrequests: Array<number | null>;
    };
    d1: {
      visible: boolean;
      databases: Array<{ id: string; name: string; binding_name: string | null }>;
      fast_timestamps: number[];
      slow_timestamps: number[];
      query_throughput: {
        read_queries: Array<number | null>;
        write_queries: Array<number | null>;
      };
      row_scans: {
        rows_read: Array<number | null>;
        rows_written: Array<number | null>;
      };
      latency_and_footprint: {
        batch_p90_ms: Array<number | null>;
        database_size_bytes: Array<number | null>;
        latest_size_bytes: number | null;
        plan_limit_bytes: number;
      };
      top_slow_queries: Array<{
        database_id: string;
        query_text: string;
        execution_count: number;
        rows_read: number;
        rows_written: number;
        avg_duration_ms: number;
        max_duration_ms: number;
      }>;
    };
    r2: {
      visible: boolean;
      buckets: Array<{ id: string; name: string; binding_name: string | null }>;
      timestamps: number[];
      storage_footprint: {
        payload_bytes: Array<number | null>;
        object_count: Array<number | null>;
        latest_payload_bytes: number | null;
        latest_object_count: number | null;
      };
      api_actions: {
        class_a_ops: Array<number | null>;
        class_b_ops: Array<number | null>;
      };
      bandwidth: {
        ingress_bytes: Array<number | null>;
        egress_bytes: Array<number | null>;
      };
    };
    durable_objects: {
      visible: boolean;
      namespaces: Array<{ id: string; name: string; binding_name: string | null }>;
      fast_timestamps: number[];
      slow_timestamps: number[];
      invocations: {
        requests: Array<number | null>;
        errors: Array<number | null>;
      };
      isolate_memory: {
        p50_bytes: Array<number | null>;
        p95_bytes: Array<number | null>;
        p99_bytes: Array<number | null>;
        p999_bytes: Array<number | null>;
      };
      storage_growth: {
        stored_bytes: Array<number | null>;
        latest_stored_bytes: number | null;
      };
    };
    workers_ai: {
      visible: boolean;
      timestamps: number[];
      inference: {
        requests: Array<number | null>;
        errors: Array<number | null>;
        by_model: Array<{ model: string; requests: number; errors: number; neurons: number }>;
      };
      neuron_burn: {
        neurons: Array<number | null>;
        total_neurons: number;
      };
    };
    logs: {
      recent_errors: ErrorGroupSummary[];
    };
  };
}

export async function buildApplicationDashboard(
  db: D1Database,
  organizationId: string,
  appId: string,
  timeframe: TimeframeKey = '1h',
  nowSec = Math.floor(Date.now() / 1000)
): Promise<DashboardPayload | null> {
  const appRow = await db
    .prepare(
      `SELECT ap.*, a.name AS account_name, a.cf_account_id,
              (SELECT COUNT(*) FROM alert_events ae WHERE ae.app_id = ap.id AND ae.status IN ('firing', 'acknowledged')) AS firing_alerts
       FROM applications ap
       JOIN cloudflare_accounts a ON a.id = ap.cf_account_record_id
       WHERE ap.id = ? AND ap.organization_id = ?`
    )
    .bind(appId, organizationId)
    .first<Record<string, unknown>>();

  if (!appRow) return null;
  const application = mapApplication(appRow);

  const spec = TIMEFRAMES[timeframe];
  const startSec = nowSec - spec.durationSec;
  const fastTimeline = buildTimeline(startSec, nowSec, spec.fastStepSec);
  const slowTimeline = buildTimeline(startSec, nowSec, spec.slowStepSec);

  const [resourcesRes, metricsRes, pollRunsRes, slowQueriesRes, recentErrors] = await Promise.all([
    db
      .prepare(
        `SELECT * FROM discovered_resources
         WHERE organization_id = ? AND app_id = ?
         ORDER BY resource_type ASC, resource_name ASC`
      )
      .bind(organizationId, appId)
      .all<Record<string, unknown>>(),
    db
      .prepare(
        `SELECT resource_type, resource_id, metric_name, bucket_ts, metric_value, tags_json
         FROM metric_points
         WHERE organization_id = ? AND app_id = ? AND bucket_ts >= ? AND bucket_ts <= ?
         ORDER BY bucket_ts ASC`
      )
      .bind(organizationId, appId, startSec - spec.slowStepSec, nowSec + 60)
      .all<MetricRow>(),
    db
      .prepare(
        `SELECT poller_type, bucket_ts FROM poll_runs
         WHERE organization_id = ? AND cf_account_record_id = ?
           AND status IN ('ok', 'partial') AND bucket_ts >= ? AND bucket_ts <= ?`
      )
      .bind(organizationId, application.cf_account_record_id, startSec - spec.slowStepSec, nowSec + 60)
      .all<{ poller_type: string; bucket_ts: number }>(),
    db
      .prepare(
        `SELECT database_id, query_text,
                SUM(execution_count) AS execution_count,
                SUM(rows_read) AS rows_read,
                SUM(rows_written) AS rows_written,
                CASE WHEN SUM(execution_count) > 0
                  THEN SUM(avg_duration_ms * execution_count) / SUM(execution_count)
                  ELSE AVG(avg_duration_ms)
                END AS avg_duration_ms,
                MAX(max_duration_ms) AS max_duration_ms
         FROM d1_slow_queries
         WHERE organization_id = ? AND app_id = ? AND bucket_ts >= ?
         GROUP BY database_id, query_hash, query_text
         ORDER BY rows_read DESC, max_duration_ms DESC
         LIMIT 20`
      )
      .bind(organizationId, appId, startSec - spec.slowStepSec)
      .all<{
        database_id: string;
        query_text: string;
        execution_count: number;
        rows_read: number;
        rows_written: number;
        avg_duration_ms: number;
        max_duration_ms: number;
      }>(),
    getApplicationErrorGroups(db, organizationId, appId, Math.floor(startSec / 3600) * 3600, 10),
  ]);

  const resources = resourcesRes.results.map(mapResource);
  const metrics = metricsRes.results;

  const fastPolled = alignPolledSet(
    pollRunsRes.results.filter((p) => p.poller_type === 'fast').map((p) => p.bucket_ts),
    spec.fastStepSec
  );
  const slowPolled = alignPolledSet(
    pollRunsRes.results.filter((p) => p.poller_type === 'slow').map((p) => p.bucket_ts),
    spec.slowStepSec
  );

  const byMetric = (resourceType: string, metricName: string) =>
    metrics.filter((m) => m.resource_type === resourceType && m.metric_name === metricName);

  // Row 1: Core Worker + Edge HTTP
  const workerReqs = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('worker', 'requests'), fastPolled, 'sum');
  const workerErrs = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('worker', 'errors'), fastPolled, 'sum');
  const errorRatePct = fastTimeline.map((_, i) => {
    const r = workerReqs[i];
    const e = workerErrs[i];
    if (r === null || e === null) return null;
    if (r <= 0) return 0;
    return Number(((e / r) * 100).toFixed(3));
  });

  const http2xx = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('zone', 'http_2xx'), fastPolled, 'sum');
  const http3xx = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('zone', 'http_3xx'), fastPolled, 'sum');
  const http4xx = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('zone', 'http_4xx'), fastPolled, 'sum');
  const http404 = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('zone', 'http_404'), fastPolled, 'sum');
  const http5xx = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('zone', 'http_5xx'), fastPolled, 'sum');
  const httpTotal = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('zone', 'http_requests'), fastPolled, 'sum');
  const cacheHits = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('zone', 'cache_hits'), fastPolled, 'sum');

  const cpuP50 = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('worker', 'cpu_time_p50'), fastPolled, 'max', false);
  const cpuP99 = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('worker', 'cpu_time_p99'), fastPolled, 'max', false);
  const wallP50 = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('worker', 'wall_time_p50'), fastPolled, 'max', false);
  const wallP99 = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('worker', 'wall_time_p99'), fastPolled, 'max', false);
  const subrequests = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('worker', 'subrequests'), fastPolled, 'sum');

  // Row 2: D1 (Conditional)
  const d1Resources = resources.filter((r) => r.resource_type === 'd1');
  const hasD1Metrics = metrics.some((m) => m.resource_type === 'd1');
  const d1Visible = d1Resources.length > 0 || hasD1Metrics;
  const d1ReadQueries = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('d1', 'read_queries'), fastPolled, 'sum');
  const d1WriteQueries = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('d1', 'write_queries'), fastPolled, 'sum');
  const d1RowsRead = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('d1', 'rows_read'), fastPolled, 'sum');
  const d1RowsWritten = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('d1', 'rows_written'), fastPolled, 'sum');
  const d1BatchP90 = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('d1', 'query_batch_p90_ms'), fastPolled, 'max', false);
  const d1DbSize = resolveGaugeSeries(slowTimeline, spec.slowStepSec, byMetric('d1', 'database_size_bytes'));

  // Row 3: R2 (Conditional)
  const r2Resources = resources.filter((r) => r.resource_type === 'r2');
  const hasR2Metrics = metrics.some((m) => m.resource_type === 'r2');
  const r2Visible = r2Resources.length > 0 || hasR2Metrics;
  const r2Payload = resolveGaugeSeries(slowTimeline, spec.slowStepSec, byMetric('r2', 'r2_payload_bytes'));
  const r2Objects = resolveGaugeSeries(slowTimeline, spec.slowStepSec, byMetric('r2', 'r2_object_count'));
  const r2ClassA = resolveSeries(slowTimeline, spec.slowStepSec, byMetric('r2', 'r2_class_a_ops'), slowPolled, 'sum');
  const r2ClassB = resolveSeries(slowTimeline, spec.slowStepSec, byMetric('r2', 'r2_class_b_ops'), slowPolled, 'sum');
  const r2Ingress = resolveSeries(slowTimeline, spec.slowStepSec, byMetric('r2', 'r2_ingress_bytes'), slowPolled, 'sum');
  const r2Egress = resolveSeries(slowTimeline, spec.slowStepSec, byMetric('r2', 'r2_egress_bytes'), slowPolled, 'sum');

  // Row 4: Durable Objects (Conditional)
  const doResources = resources.filter((r) => r.resource_type === 'durable_object');
  const hasDoMetrics = metrics.some((m) => m.resource_type === 'durable_object');
  const doVisible = doResources.length > 0 || hasDoMetrics;
  const doReqs = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('durable_object', 'requests'), fastPolled, 'sum');
  const doErrs = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('durable_object', 'errors'), fastPolled, 'sum');
  const doMemP50 = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('durable_object', 'memory_p50_bytes'), fastPolled, 'max', false);
  const doMemP95 = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('durable_object', 'memory_p95_bytes'), fastPolled, 'max', false);
  const doMemP99 = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('durable_object', 'memory_p99_bytes'), fastPolled, 'max', false);
  const doMemP999 = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('durable_object', 'memory_p999_bytes'), fastPolled, 'max', false);
  const doStored = resolveGaugeSeries(slowTimeline, spec.slowStepSec, byMetric('durable_object', 'do_stored_bytes'));

  // Row 5: Workers AI (Conditional)
  const aiResources = resources.filter((r) => r.resource_type === 'ai');
  const aiMetrics = metrics.filter((m) => m.resource_type === 'ai');
  const aiVisible = aiResources.length > 0 || aiMetrics.length > 0;
  const aiReqs = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('ai', 'ai_requests'), fastPolled, 'sum');
  const aiErrs = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('ai', 'ai_errors'), fastPolled, 'sum');
  const aiNeurons = resolveSeries(fastTimeline, spec.fastStepSec, byMetric('ai', 'neurons'), fastPolled, 'sum');

  const modelMap = new Map<string, { model: string; requests: number; errors: number; neurons: number }>();
  for (const m of aiMetrics) {
    const tags = safeJsonParse<{ model?: string }>(m.tags_json, {});
    const model = tags.model || m.resource_id.replace(/^ai:/, '');
    let entry = modelMap.get(model);
    if (!entry) {
      entry = { model, requests: 0, errors: 0, neurons: 0 };
      modelMap.set(model, entry);
    }
    if (m.metric_name === 'ai_requests') entry.requests += m.metric_value;
    else if (m.metric_name === 'ai_errors') entry.errors += m.metric_value;
    else if (m.metric_name === 'neurons') entry.neurons += m.metric_value;
  }

  const totalRequests = sumNonNull(workerReqs);
  const totalErrors = sumNonNull(workerErrs);
  const totalHttp = sumNonNull(httpTotal);
  const totalCacheHits = sumNonNull(cacheHits);

  return {
    application,
    timeframe,
    window: {
      start_ts: startSec,
      end_ts: nowSec,
      fast_step_sec: spec.fastStepSec,
      slow_step_sec: spec.slowStepSec,
    },
    resources,
    summary: {
      total_requests: totalRequests,
      total_errors: totalErrors,
      error_rate_pct: totalRequests > 0 ? Number(((totalErrors / totalRequests) * 100).toFixed(2)) : 0,
      p99_cpu_ms: latestNonNull(cpuP99),
      p99_wall_ms: latestNonNull(wallP99),
      total_subrequests: sumNonNull(subrequests),
      cache_hit_pct: totalHttp > 0 ? Number(((totalCacheHits / totalHttp) * 100).toFixed(1)) : null,
      firing_alerts: application.firing_alerts ?? 0,
    },
    panels: {
      core: {
        visible: true,
        timestamps: fastTimeline,
        traffic_and_errors: {
          requests: workerReqs,
          errors: workerErrs,
          error_rate_pct: errorRatePct,
        },
        http_responses: {
          status_2xx: http2xx,
          status_3xx: http3xx,
          status_4xx: http4xx,
          status_404: http404,
          status_5xx: http5xx,
          cache_hits: cacheHits,
        },
        latency: {
          cpu_p50_ms: cpuP50,
          cpu_p99_ms: cpuP99,
          wall_p50_ms: wallP50,
          wall_p99_ms: wallP99,
        },
        subrequests,
      },
      d1: {
        visible: d1Visible,
        databases: d1Resources.map((r) => ({
          id: r.resource_id,
          name: r.resource_name,
          binding_name: r.binding_name,
        })),
        fast_timestamps: fastTimeline,
        slow_timestamps: slowTimeline,
        query_throughput: {
          read_queries: d1ReadQueries,
          write_queries: d1WriteQueries,
        },
        row_scans: {
          rows_read: d1RowsRead,
          rows_written: d1RowsWritten,
        },
        latency_and_footprint: {
          batch_p90_ms: d1BatchP90,
          database_size_bytes: d1DbSize,
          latest_size_bytes: latestNonNull(d1DbSize),
          plan_limit_bytes: 10 * 1024 * 1024 * 1024,
        },
        top_slow_queries: slowQueriesRes.results.map((q) => ({
          database_id: q.database_id,
          query_text: q.query_text,
          execution_count: Number(q.execution_count),
          rows_read: Number(q.rows_read),
          rows_written: Number(q.rows_written),
          avg_duration_ms: Number(Number(q.avg_duration_ms).toFixed(2)),
          max_duration_ms: Number(Number(q.max_duration_ms).toFixed(2)),
        })),
      },
      r2: {
        visible: r2Visible,
        buckets: r2Resources.map((r) => ({
          id: r.resource_id,
          name: r.resource_name,
          binding_name: r.binding_name,
        })),
        timestamps: slowTimeline,
        storage_footprint: {
          payload_bytes: r2Payload,
          object_count: r2Objects,
          latest_payload_bytes: latestNonNull(r2Payload),
          latest_object_count: latestNonNull(r2Objects),
        },
        api_actions: {
          class_a_ops: r2ClassA,
          class_b_ops: r2ClassB,
        },
        bandwidth: {
          ingress_bytes: r2Ingress,
          egress_bytes: r2Egress,
        },
      },
      durable_objects: {
        visible: doVisible,
        namespaces: doResources.map((r) => ({
          id: r.resource_id,
          name: r.resource_name,
          binding_name: r.binding_name,
        })),
        fast_timestamps: fastTimeline,
        slow_timestamps: slowTimeline,
        invocations: {
          requests: doReqs,
          errors: doErrs,
        },
        isolate_memory: {
          p50_bytes: doMemP50,
          p95_bytes: doMemP95,
          p99_bytes: doMemP99,
          p999_bytes: doMemP999,
        },
        storage_growth: {
          stored_bytes: doStored,
          latest_stored_bytes: latestNonNull(doStored),
        },
      },
      workers_ai: {
        visible: aiVisible,
        timestamps: fastTimeline,
        inference: {
          requests: aiReqs,
          errors: aiErrs,
          by_model: Array.from(modelMap.values()).sort((a, b) => b.neurons - a.neurons),
        },
        neuron_burn: {
          neurons: aiNeurons,
          total_neurons: sumNonNull(aiNeurons),
        },
      },
      logs: {
        recent_errors: recentErrors,
      },
    },
  };
}
