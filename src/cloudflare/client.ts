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
    const enriched: CfWorkerScript[] = [];

    for (const script of scripts) {
      if (Array.isArray(script.bindings)) {
        enriched.push(script);
        continue;
      }
      // Best-effort fetch of script settings to inspect D1/R2/DO/AI bindings.
      const settingsRes = await this.restGet<{ bindings?: CfWorkerBinding[] }>(
        `/accounts/${encodeURIComponent(cfAccountId)}/workers/scripts/${encodeURIComponent(script.id)}/settings`
      );
      enriched.push({
        ...script,
        bindings: settingsRes.ok && Array.isArray(settingsRes.data?.result?.bindings)
          ? settingsRes.data!.result!.bindings
          : [],
      });
    }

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

    for (const zone of zonesRes.zones) {
      const routeRes = await this.listZoneRoutes(zone.id);
      if (!routeRes.ok) continue;
      for (const route of routeRes.routes) {
        if (!route.script) continue;
        if (!routesByScript[route.script]) routesByScript[route.script] = [];
        if (!routesByScript[route.script].includes(route.pattern)) {
          routesByScript[route.script].push(route.pattern);
        }
        if (!zoneIdsByScript[route.script]) zoneIdsByScript[route.script] = [];
        if (!zoneIdsByScript[route.script].includes(zone.id)) {
          zoneIdsByScript[route.script].push(zone.id);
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
