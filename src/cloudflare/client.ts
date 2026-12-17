/**
 * Cloudflare REST & GraphQL API client (pull-only, read-only).
 */

export const CF_API_BASE = 'https://api.cloudflare.com/client/v4';
export const CF_GRAPHQL_ENDPOINT = `${CF_API_BASE}/graphql`;

export interface CfApiEnvelope<T> {
  success: boolean;
  errors?: Array<{ code?: number; message?: string }>;
  messages?: Array<{ code?: number; message?: string }>;
  result: T;
  result_info?: {
    page?: number;
    per_page?: number;
    total_pages?: number;
    count?: number;
    total_count?: number;
    cursor?: string;
  };
}

export interface TokenVerifyResult {
  valid: boolean;
  status: string;
  id?: string;
  error?: string;
}

export interface GraphqlProbeResult {
  ok: boolean;
  error?: string;
}

export interface CfWorkerBinding {
  name: string;
  type: string;
  id?: string; // D1 database UUID
  bucket_name?: string; // R2 bucket
  namespace_id?: string; // DO or KV namespace
  class_name?: string; // DO class
  script_name?: string; // DO script
}

export interface CfWorkerScript {
  id: string; // script name
  created_on?: string;
  modified_on?: string;
  bindings?: CfWorkerBinding[];
}

export interface CfD1Database {
  uuid: string;
  name: string;
  created_at?: string;
  file_size?: number;
  num_tables?: number;
  version?: string;
}

export interface CfR2Bucket {
  name: string;
  creation_date?: string;
  location?: string;
  storage_class?: string;
}

export interface CfDurableObjectNamespace {
  id: string;
  name: string;
  script?: string | null;
  class?: string | null;
  environment?: string | null;
}

export interface CfZone {
  id: string;
  name: string;
  status?: string;
  account?: { id?: string; name?: string };
}

export interface CfWorkerRoute {
  id: string;
  pattern: string;
  script?: string;
}

export interface CfCustomDomain {
  id: string;
  hostname: string;
  service: string;
  zone_id?: string;
  zone_name?: string;
  environment?: string;
}

export interface CfPagesProject {
  id?: string;
  name: string;
  subdomain?: string;
  domains?: string[];
  created_on?: string;
}

export interface ObservabilityFilter {
  key: string;
  operation: 'eq' | 'neq' | 'gt' | 'gte' | 'lt' | 'lte' | 'includes' | 'exists';
  type: 'string' | 'number' | 'boolean';
  value?: string | number | boolean;
}

export interface ObservabilityLogQuery {
  fromMs: number;
  toMs: number;
  scriptName?: string;
  filters?: ObservabilityFilter[];
  filterCombination?: 'and' | 'or';
  search?: string;
  limit?: number;
  signal?: AbortSignal;
}

export interface NormalizedLogEvent {
  id: string;
  timestamp: string;
  timestamp_ms: number;
  script_name: string;
  level: 'error' | 'warn' | 'info' | 'debug';
  outcome: string | null;
  event_type: string | null;
  message: string;
  request_method: string | null;
  request_url: string | null;
  response_status: number | null;
  request_id: string | null;
  cpu_time_ms: number | null;
  wall_time_ms: number | null;
  details: Record<string, unknown>;
}

export interface ObservabilityQueryResult {
  ok: boolean;
  events: NormalizedLogEvent[];
  permissionMissing?: boolean;
  status: number;
  error?: string;
}

function asRecord(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  fn: (item: T) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIdx = 0;
  const workerCount = Math.min(Math.max(1, limit), items.length);
  const runners = Array.from({ length: workerCount }, async () => {
    while (nextIdx < items.length) {
      const idx = nextIdx++;
      results[idx] = await fn(items[idx]);
    }
  });
  await Promise.all(runners);
  return results;
}

export function normalizeObservabilityEvent(rawInput: unknown): NormalizedLogEvent | null {
  const raw = asRecord(rawInput);
  if (Object.keys(raw).length === 0) return null;

  const meta = asRecord(raw.$metadata);
  const workers = asRecord(raw.$workers);
  const ev = asRecord(workers.event);
  const req = asRecord(ev.request);
  const res = asRecord(ev.response);

  let tsMs = Date.now();
  const rawTs = raw.timestamp ?? meta.timestamp;
  if (typeof rawTs === 'number' && Number.isFinite(rawTs)) {
    tsMs = rawTs > 1e12 ? rawTs : rawTs * 1000;
  } else if (typeof rawTs === 'string') {
    const parsed = Date.parse(rawTs);
    if (!Number.isNaN(parsed)) tsMs = parsed;
  }

  const scriptName = String(meta.service || workers.scriptName || 'unknown');
  const outcome = typeof workers.outcome === 'string' && workers.outcome ? workers.outcome : null;
  const eventType =
    typeof workers.eventType === 'string' && workers.eventType
      ? workers.eventType
      : typeof meta.type === 'string' && meta.type
        ? meta.type
        : null;
  const requestMethod = typeof req.method === 'string' ? req.method : null;
  const requestUrl = typeof req.url === 'string' ? req.url : null;
  const responseStatus = typeof res.status === 'number' && Number.isFinite(res.status) ? res.status : null;
  const requestId =
    typeof meta.requestId === 'string'
      ? meta.requestId
      : typeof workers.requestId === 'string'
        ? workers.requestId
        : null;
  const cpuTimeMs =
    typeof workers.cpuTimeMs === 'number' && Number.isFinite(workers.cpuTimeMs) ? workers.cpuTimeMs : null;
  const wallTimeMs =
    typeof workers.wallTimeMs === 'number' && Number.isFinite(workers.wallTimeMs) ? workers.wallTimeMs : null;

  // Determine level resiliently across console logs, exceptions, and HTTP invocations
  const rawLevel = String(meta.level || raw.level || '').toLowerCase();
  const isFailureOutcome = Boolean(outcome && outcome !== 'ok');
  let level: 'error' | 'warn' | 'info' | 'debug' = 'info';
  if (
    rawLevel === 'error' ||
    rawLevel === 'fatal' ||
    isFailureOutcome ||
    (responseStatus !== null && responseStatus >= 500)
  ) {
    level = 'error';
  } else if (rawLevel === 'warn' || rawLevel === 'warning' || (responseStatus !== null && responseStatus >= 400)) {
    level = 'warn';
  } else if (rawLevel === 'debug' || rawLevel === 'trace') {
    level = 'debug';
  }

  // Extract most informative message
  let message = '';
  if (typeof meta.message === 'string' && meta.message.trim()) {
    message = meta.message.trim();
  } else if (typeof meta.error === 'string' && meta.error.trim()) {
    message = meta.error.trim();
  } else if (Array.isArray(workers.exceptions) && workers.exceptions.length > 0) {
    const ex = asRecord(workers.exceptions[0]);
    const exName = typeof ex.name === 'string' ? ex.name : '';
    const exMsg = typeof ex.message === 'string' ? ex.message : '';
    message = [exName, exMsg].filter(Boolean).join(': ');
  } else if (typeof raw.message === 'string' && raw.message.trim()) {
    message = raw.message.trim();
  } else if (requestMethod && requestUrl) {
    let pathDisplay = requestUrl;
    try {
      const u = new URL(requestUrl);
      pathDisplay = `${u.pathname}${u.search}`;
    } catch {
      // keep raw URL
    }
    message = `${requestMethod} ${pathDisplay}${responseStatus !== null ? ` → ${responseStatus}` : ''}${
      isFailureOutcome ? ` (${outcome})` : ''
    }`;
  } else if (isFailureOutcome) {
    message = `Worker ${outcome}${eventType ? ` (${eventType})` : ''}`;
  } else {
    message = `${eventType || 'event'} (${scriptName})`;
  }

  const id = String(meta.id || raw.id || `${scriptName}-${tsMs}-${requestId || Math.random().toString(36).slice(2, 8)}`);

  return {
    id,
    timestamp: new Date(tsMs).toISOString(),
    timestamp_ms: tsMs,
    script_name: scriptName,
    level,
    outcome,
    event_type: eventType,
    message: message.slice(0, 1000),
    request_method: requestMethod,
    request_url: requestUrl ? requestUrl.slice(0, 500) : null,
    response_status: responseStatus,
    request_id: requestId,
    cpu_time_ms: cpuTimeMs,
    wall_time_ms: wallTimeMs,
    details: raw,
  };
}

export interface AccountScanResult {
  workers: CfWorkerScript[];
  pagesProjects: CfPagesProject[];
  d1Databases: CfD1Database[];
  r2Buckets: CfR2Bucket[];
  doNamespaces: CfDurableObjectNamespace[];
  zones: CfZone[];
  routesByScript: Record<string, string[]>;
  customDomainsByScript: Record<string, string[]>;
  zoneIdsByScript: Record<string, string[]>;
  permissions: Record<string, boolean>;
  warnings: string[];
}

let defaultFetchFn: typeof fetch = (...args) => fetch(...args);

/** Allows tests to override the default outbound fetch used by CloudflareClient. */
export function setCloudflareFetch(fn: typeof fetch | null): void {
  defaultFetchFn = fn ?? ((...args) => fetch(...args));
}

export class CloudflareClient {
  private readonly token: string;
  private readonly fetchFn: typeof fetch;

  constructor(token: string, fetchFn?: typeof fetch) {
    this.token = token;
    const target = fetchFn ?? defaultFetchFn;
    // Wrap so calling this.fetchFn never binds `this` to CloudflareClient
    // (required by Cloudflare Workers' global fetch).
    this.fetchFn = (input, init) => target(input, init);
  }

  private authHeaders(): Record<string, string> {
    return {
      Authorization: `Bearer ${this.token}`,
      'Content-Type': 'application/json',
    };
  }

  private async restGet<T>(path: string): Promise<{ ok: boolean; status: number; data?: CfApiEnvelope<T>; error?: string }> {
    try {
      const res = await this.fetchFn(`${CF_API_BASE}${path}`, {
        method: 'GET',
        headers: this.authHeaders(),
      });
      const text = await res.text();
      let parsed: CfApiEnvelope<T> | undefined;
      try {
        parsed = JSON.parse(text) as CfApiEnvelope<T>;
      } catch {
        return { ok: false, status: res.status, error: `HTTP ${res.status}: non-JSON response` };
      }

      if (!res.ok || !parsed.success) {
        const msg =
          parsed.errors?.map((e) => e.message).filter(Boolean).join('; ') ||
          `Cloudflare API returned HTTP ${res.status}`;
        return { ok: false, status: res.status, data: parsed, error: msg };
      }

      return { ok: true, status: res.status, data: parsed };
    } catch (err) {
      return {
        ok: false,
        status: 0,
        error: err instanceof Error ? err.message : 'network error contacting Cloudflare API',
      };
    }
  }

  private async restGetAllPages<T>(
    basePath: string,
    maxPages = 20
  ): Promise<{ ok: boolean; items: T[]; error?: string }> {
    const first = await this.restGet<T[]>(basePath);
    if (!first.ok) return { ok: false, items: [], error: first.error };
    const items: T[] = Array.isArray(first.data?.result) ? [...first.data!.result] : [];
    const totalPages = Math.min(Number(first.data?.result_info?.total_pages ?? 1), maxPages);
    if (!Number.isFinite(totalPages) || totalPages <= 1) {
      return { ok: true, items };
    }
    const sep = basePath.includes('?') ? '&' : '?';
    for (let page = 2; page <= totalPages; page++) {
      const next = await this.restGet<T[]>(`${basePath}${sep}page=${page}`);
      if (!next.ok) break;
      const pageItems = Array.isArray(next.data?.result) ? next.data!.result : [];
      if (pageItems.length === 0) break;
      items.push(...pageItems);
    }
    return { ok: true, items };
  }

  private async restPost<T>(
    path: string,
    body: unknown,
    signal?: AbortSignal
  ): Promise<{ ok: boolean; status: number; data?: CfApiEnvelope<T>; error?: string }> {
    try {
      const res = await this.fetchFn(`${CF_API_BASE}${path}`, {
        method: 'POST',
        headers: this.authHeaders(),
        body: JSON.stringify(body),
        ...(signal ? { signal } : {}),
      });
      const text = await res.text();
      let parsed: CfApiEnvelope<T> | undefined;
      try {
        parsed = JSON.parse(text) as CfApiEnvelope<T>;
      } catch {
        return { ok: false, status: res.status, error: `HTTP ${res.status}: non-JSON response` };
      }

      if (!res.ok || !parsed.success) {
        const msg =
          parsed.errors?.map((e) => e.message).filter(Boolean).join('; ') ||
          `Cloudflare API returned HTTP ${res.status}`;
        return { ok: false, status: res.status, data: parsed, error: msg };
      }

      return { ok: true, status: res.status, data: parsed };
    } catch (err) {
      return {
        ok: false,
        status: 0,
        error: err instanceof Error ? err.message : 'network error contacting Cloudflare API',
      };
    }
  }

  /**
   * Queries Cloudflare Workers Observability Telemetry API (pull-only live logs & exceptions).
   */
  async queryObservabilityLogs(
    cfAccountId: string,
    opts: ObservabilityLogQuery
  ): Promise<ObservabilityQueryResult> {
    const filters: ObservabilityFilter[] = [];
    if (opts.scriptName) {
      filters.push({
        key: '$metadata.service',
        operation: 'eq',
        type: 'string',
        value: opts.scriptName,
      });
    }
    if (opts.filters?.length) {
      filters.push(...opts.filters);
    }

    const limit = Math.min(Math.max(1, Math.round(opts.limit ?? 100)), 250);
    const parameters: Record<string, unknown> = {
      datasets: ['cloudflare-workers'],
      filterCombination: opts.filterCombination ?? 'and',
      filters,
      limit,
    };
    if (opts.search && opts.search.trim()) {
      parameters.needle = {
        value: opts.search.trim().slice(0, 200),
        isRegex: false,
        matchCase: false,
      };
    }

    const payload = {
      queryId: `datapup-${Date.now()}`,
      view: 'events',
      timeframe: {
        from: Math.max(0, Math.floor(opts.fromMs)),
        to: Math.max(0, Math.floor(opts.toMs)),
      },
      limit,
      parameters,
    };

    const res = await this.restPost<{ events?: { events?: unknown[] } | unknown[] }>(
      `/accounts/${encodeURIComponent(cfAccountId)}/workers/observability/telemetry/query`,
      payload,
      opts.signal
    );

    if (!res.ok) {
      const isPerm =
        res.status === 401 ||
        res.status === 403 ||
        /permission|unauthorized|forbidden|authentication/i.test(res.error || '');
      return {
        ok: false,
        events: [],
        permissionMissing: isPerm,
        status: res.status,
        error: res.error || 'Workers Observability query failed',
      };
    }

    const rawResult = res.data?.result;
    const rawEvents = Array.isArray(rawResult?.events)
      ? rawResult.events
      : Array.isArray((rawResult?.events as { events?: unknown[] } | undefined)?.events)
        ? (rawResult!.events as { events: unknown[] }).events
        : [];

    const events = rawEvents
      .map((item) => normalizeObservabilityEvent(item))
      .filter((item): item is NormalizedLogEvent => item !== null)
      .sort((a, b) => b.timestamp_ms - a.timestamp_ms);

    return { ok: true, events, status: res.status };
  }

  async verifyToken(): Promise<TokenVerifyResult> {
    const res = await this.restGet<{ id?: string; status?: string }>('/user/tokens/verify');
    if (!res.ok || !res.data?.result) {
      return { valid: false, status: 'invalid', error: res.error || 'token verification failed' };
    }
    const status = res.data.result.status || 'unknown';
    return {
      valid: status === 'active',
      status,
      id: res.data.result.id,
      error: status === 'active' ? undefined : `token status is ${status}`,
    };
  }

  async graphql<T = Record<string, unknown>>(
    query: string,
    variables: Record<string, unknown> = {}
  ): Promise<{ ok: boolean; data?: T; errors?: string[]; status: number }> {
    try {
      const res = await this.fetchFn(CF_GRAPHQL_ENDPOINT, {
        method: 'POST',
        headers: this.authHeaders(),
        body: JSON.stringify({ query, variables }),
      });
      const text = await res.text();
      let parsed: { data?: T; errors?: Array<{ message?: string }> };
      try {
        parsed = JSON.parse(text) as { data?: T; errors?: Array<{ message?: string }> };
      } catch {
        return { ok: false, status: res.status, errors: [`HTTP ${res.status}: non-JSON GraphQL response`] };
      }

      const errorMessages = (parsed.errors || [])
        .map((e) => e.message)
        .filter((m): m is string => Boolean(m));

      if (!res.ok || (errorMessages.length > 0 && !parsed.data)) {
        return {
          ok: false,
          status: res.status,
          data: parsed.data,
          errors: errorMessages.length > 0 ? errorMessages : [`GraphQL HTTP ${res.status}`],
        };
      }

      return {
        ok: errorMessages.length === 0,
        status: res.status,
        data: parsed.data,
        errors: errorMessages.length > 0 ? errorMessages : undefined,
      };
    } catch (err) {
      return {
        ok: false,
        status: 0,
        errors: [err instanceof Error ? err.message : 'network error contacting Cloudflare GraphQL'],
      };
    }
  }

  async probeGraphQLAnalytics(cfAccountId: string): Promise<GraphqlProbeResult> {
    const query = `
      query DatapupConnectivityProbe($accountTag: string!) {
        viewer {
          accounts(filter: { accountTag: $accountTag }) {
            accountTag
          }
        }
      }
    `;
    const res = await this.graphql<{
      viewer?: { accounts?: Array<{ accountTag?: string }> };
    }>(query, { accountTag: cfAccountId });

    if (!res.ok) {
      return { ok: false, error: res.errors?.join('; ') || 'GraphQL analytics probe failed' };
    }
    const accounts = res.data?.viewer?.accounts;
    if (!Array.isArray(accounts) || accounts.length === 0) {
      return {
        ok: false,
        error: 'Account ID not accessible via GraphQL Analytics with this token',
      };
    }
    return { ok: true };
  }

  async listWorkers(cfAccountId: string): Promise<{ ok: boolean; scripts: CfWorkerScript[]; error?: string }> {
    const res = await this.restGet<CfWorkerScript[]>(`/accounts/${encodeURIComponent(cfAccountId)}/workers/scripts`);
    if (!res.ok) return { ok: false, scripts: [], error: res.error };

    const scripts = Array.isArray(res.data?.result) ? res.data!.result : [];
    const enriched = await mapWithConcurrency(scripts, 5, async (script) => {
      if (Array.isArray(script.bindings)) {
        return script;
      }
      // Best-effort fetch of script settings to inspect D1/R2/DO/AI bindings.
      const settingsRes = await this.restGet<{ bindings?: CfWorkerBinding[] }>(
        `/accounts/${encodeURIComponent(cfAccountId)}/workers/scripts/${encodeURIComponent(script.id)}/settings`
      );
      return {
        ...script,
        bindings: settingsRes.ok && Array.isArray(settingsRes.data?.result?.bindings)
          ? settingsRes.data!.result!.bindings
          : [],
      };
    });

    return { ok: true, scripts: enriched };
  }

  async listD1Databases(cfAccountId: string): Promise<{ ok: boolean; databases: CfD1Database[]; error?: string }> {
    const res = await this.restGetAllPages<CfD1Database>(
      `/accounts/${encodeURIComponent(cfAccountId)}/d1/database`
    );
    if (!res.ok) return { ok: false, databases: [], error: res.error };
    return { ok: true, databases: res.items };
  }

  async listR2Buckets(cfAccountId: string): Promise<{ ok: boolean; buckets: CfR2Bucket[]; error?: string }> {
    const basePath = `/accounts/${encodeURIComponent(cfAccountId)}/r2/buckets`;
    const first = await this.restGet<{ buckets?: CfR2Bucket[] } | CfR2Bucket[]>(basePath);
    if (!first.ok) return { ok: false, buckets: [], error: first.error };

    const extract = (result: { buckets?: CfR2Bucket[] } | CfR2Bucket[] | undefined): CfR2Bucket[] =>
      Array.isArray(result) ? result : Array.isArray(result?.buckets) ? result.buckets : [];

    const buckets: CfR2Bucket[] = [...extract(first.data?.result)];
    const seenCursors = new Set<string>();
    let cursor = first.data?.result_info?.cursor;

    for (let page = 2; page <= 20 && cursor && !seenCursors.has(cursor); page++) {
      seenCursors.add(cursor);
      const next = await this.restGet<{ buckets?: CfR2Bucket[] } | CfR2Bucket[]>(
        `${basePath}?cursor=${encodeURIComponent(cursor)}`
      );
      if (!next.ok) break;
      const nextBuckets = extract(next.data?.result);
      if (nextBuckets.length === 0) break;
      buckets.push(...nextBuckets);
      cursor = next.data?.result_info?.cursor;
    }

    return { ok: true, buckets };
  }

  async listDurableObjectNamespaces(
    cfAccountId: string
  ): Promise<{ ok: boolean; namespaces: CfDurableObjectNamespace[]; error?: string }> {
    const res = await this.restGetAllPages<CfDurableObjectNamespace>(
      `/accounts/${encodeURIComponent(cfAccountId)}/workers/durable_objects/namespaces`
    );
    if (!res.ok) return { ok: false, namespaces: [], error: res.error };
    return { ok: true, namespaces: res.items };
  }

  async listZones(cfAccountId: string): Promise<{ ok: boolean; zones: CfZone[]; error?: string }> {
    const res = await this.restGetAllPages<CfZone>(
      `/zones?account.id=${encodeURIComponent(cfAccountId)}&per_page=50`
    );
    if (!res.ok) return { ok: false, zones: [], error: res.error };
    const zones = res.items.filter((z) => !z.account?.id || z.account.id === cfAccountId);
    return { ok: true, zones };
  }

  async listZoneRoutes(zoneId: string): Promise<{ ok: boolean; routes: CfWorkerRoute[]; error?: string }> {
    const res = await this.restGetAllPages<CfWorkerRoute>(
      `/zones/${encodeURIComponent(zoneId)}/workers/routes`
    );
    if (!res.ok) return { ok: false, routes: [], error: res.error };
    return { ok: true, routes: res.items };
  }

  async listCustomDomains(cfAccountId: string): Promise<{ ok: boolean; domains: CfCustomDomain[]; error?: string }> {
    const res = await this.restGetAllPages<CfCustomDomain>(
      `/accounts/${encodeURIComponent(cfAccountId)}/workers/domains`
    );
    if (!res.ok) return { ok: false, domains: [], error: res.error };
    return { ok: true, domains: res.items };
  }

  async listPagesProjects(cfAccountId: string): Promise<{ ok: boolean; projects: CfPagesProject[]; error?: string }> {
    const res = await this.restGetAllPages<CfPagesProject>(
      `/accounts/${encodeURIComponent(cfAccountId)}/pages/projects`
    );
    if (!res.ok) return { ok: false, projects: [], error: res.error };
    return { ok: true, projects: res.items };
  }

  async scanAccount(cfAccountId: string): Promise<AccountScanResult> {
    const warnings: string[] = [];
    const permissions: Record<string, boolean> = {};

    const [workersRes, pagesRes, d1Res, r2Res, doRes, zonesRes, domainsRes] = await Promise.all([
      this.listWorkers(cfAccountId),
      this.listPagesProjects(cfAccountId),
      this.listD1Databases(cfAccountId),
      this.listR2Buckets(cfAccountId),
      this.listDurableObjectNamespaces(cfAccountId),
      this.listZones(cfAccountId),
      this.listCustomDomains(cfAccountId),
    ]);

    permissions.workers_scripts = workersRes.ok;
    permissions.pages = pagesRes.ok;
    permissions.d1 = d1Res.ok;
    permissions.r2 = r2Res.ok;
    permissions.durable_objects = doRes.ok;
    permissions.zones = zonesRes.ok;

    if (!workersRes.ok && workersRes.error) warnings.push(`Workers: ${workersRes.error}`);
    if (!d1Res.ok && d1Res.error) warnings.push(`D1: ${d1Res.error}`);
    if (!r2Res.ok && r2Res.error) warnings.push(`R2: ${r2Res.error}`);
    if (!doRes.ok && doRes.error) warnings.push(`Durable Objects: ${doRes.error}`);
    if (!zonesRes.ok && zonesRes.error) warnings.push(`Zones: ${zonesRes.error}`);

    const routesByScript: Record<string, string[]> = {};
    const customDomainsByScript: Record<string, string[]> = {};
    const zoneIdsByScript: Record<string, string[]> = {};

    const zoneRouteResults = await mapWithConcurrency(zonesRes.zones, 5, async (zone) => ({
      zoneId: zone.id,
      routeRes: await this.listZoneRoutes(zone.id),
    }));

    for (const { zoneId, routeRes } of zoneRouteResults) {
      if (!routeRes.ok) continue;
      for (const route of routeRes.routes) {
        if (!route.script) continue;
        if (!routesByScript[route.script]) routesByScript[route.script] = [];
        if (!routesByScript[route.script].includes(route.pattern)) {
          routesByScript[route.script].push(route.pattern);
        }
        if (!zoneIdsByScript[route.script]) zoneIdsByScript[route.script] = [];
        if (!zoneIdsByScript[route.script].includes(zoneId)) {
          zoneIdsByScript[route.script].push(zoneId);
        }
      }
    }

    if (domainsRes.ok) {
      for (const domain of domainsRes.domains) {
        if (!domain.service) continue;
        if (!customDomainsByScript[domain.service]) customDomainsByScript[domain.service] = [];
        if (!customDomainsByScript[domain.service].includes(domain.hostname)) {
          customDomainsByScript[domain.service].push(domain.hostname);
        }
        if (domain.zone_id) {
          if (!zoneIdsByScript[domain.service]) zoneIdsByScript[domain.service] = [];
          if (!zoneIdsByScript[domain.service].includes(domain.zone_id)) {
            zoneIdsByScript[domain.service].push(domain.zone_id);
          }
        }
      }
    }

    return {
      workers: workersRes.scripts,
      pagesProjects: pagesRes.ok ? pagesRes.projects : [],
      d1Databases: d1Res.databases,
      r2Buckets: r2Res.buckets,
      doNamespaces: doRes.namespaces,
      zones: zonesRes.zones,
      routesByScript,
      customDomainsByScript,
      zoneIdsByScript,
      permissions,
      warnings,
    };
  }
}
