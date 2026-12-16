/**
 * Account Auto-Discovery & Application Topology Grouping Engine.
 *
 * Grouping rules (datapup-plan.txt Section 3):
 * 1. Primary Anchor: each Worker script becomes an Application.
 * 2. Direct Binding Mapping (high confidence): D1 UUIDs, R2 bucket names,
 *    Durable Object namespace IDs/script links, Workers AI binding flags.
 * 3. Naming Heuristic Fallback (medium confidence): normalized prefix/suffix/
 *    substring match against Worker script names.
 * 4. Shared/Unassigned Bucket (low confidence): unattached resources go to
 *    "Account Shared Infrastructure" (__shared__) so there are zero blind spots.
 * 5. Lifecycle State Handling: unseen entities transition to `archived` without
 *    destroying historical telemetry.
 */
import { CloudflareClient, type CfWorkerBinding } from '../cloudflare/client';
import { decryptSecret } from '../crypto/tokenCrypto';
import type { CloudflareAccountWithSecret, Env, MatchConfidence, ResourceType } from '../types';
import { nowIso } from '../utils/validation';

export const SHARED_BUCKET_SCRIPT = '__shared__';
export const SHARED_BUCKET_NAME = 'Account Shared Infrastructure';

export interface DiscoverySummary {
  applications_active: number;
  applications_archived: number;
  resources_active: number;
  resources_archived: number;
  warnings: string[];
  permissions: Record<string, boolean>;
}

/** Default 7 out-of-the-box alert rules from datapup-plan.txt Section 6. */
export const DEFAULT_ALERT_RULES = [
  {
    rule_key: 'worker_error_spike',
    name: 'Worker Error Rate Spike',
    description: 'Error Rate (errors / requests) > 2.0% for 5 consecutive minutes',
    metric_target: 'worker.error_rate_pct',
    threshold_value: 2.0,
    window_minutes: 5,
    severity: 'critical' as const,
    config: { min_requests: 10 },
  },
  {
    rule_key: 'static_asset_404_surge',
    name: 'Static Asset 404 Surge',
    description: '404 Status Ratio > 5.0% of total edge requests for 3 consecutive minutes',
    metric_target: 'zone.status_404_pct',
    threshold_value: 5.0,
    window_minutes: 3,
    severity: 'high' as const,
    config: { min_requests: 20 },
  },
  {
    rule_key: 'd1_scan_inefficiency',
    name: 'D1 Row Scan Inefficiency',
    description: 'Ratio of rowsRead / readQueries > 250 for 10 consecutive minutes',
    metric_target: 'd1.rows_per_read_query',
    threshold_value: 250,
    window_minutes: 10,
    severity: 'medium' as const,
    config: { min_queries: 5 },
  },
  {
    rule_key: 'd1_storage_warning',
    name: 'D1 Storage Warning',
    description: 'Database size exceeds 85% of allocated tier (default 10 GB Workers Paid)',
    metric_target: 'd1.storage_pct',
    threshold_value: 85,
    window_minutes: 15,
    severity: 'medium' as const,
    config: { tier_limit_bytes: 10 * 1024 * 1024 * 1024 },
  },
  {
    rule_key: 'r2_storage_threshold',
    name: 'R2 Storage Soft Quota',
    description: 'Bucket storage size exceeds configured soft quota (default 50 GB)',
    metric_target: 'r2.storage_bytes',
    threshold_value: 50 * 1024 * 1024 * 1024,
    window_minutes: 15,
    severity: 'low' as const,
    config: {},
  },
  {
    rule_key: 'do_memory_leak_creep',
    name: 'Durable Object Memory Creep',
    description: 'memoryUsageBytesP99 monotonically increases for 3 consecutive hours',
    metric_target: 'durable_object.memory_p99',
    threshold_value: 3,
    window_minutes: 180,
    severity: 'high' as const,
    config: { min_increase_pct: 5 },
  },
  {
    rule_key: 'ai_burn_exceeded',
    name: 'Workers AI Neuron Burn Exceeded',
    description: 'Hourly Neuron consumption exceeds budget ceiling (default 10,000 Neurons/hr)',
    metric_target: 'ai.neurons_hourly',
    threshold_value: 10_000,
    window_minutes: 60,
    severity: 'medium' as const,
    config: {},
  },
];

export async function ensureDefaultAlertRules(
  db: D1Database,
  organizationId: string,
  cfAccountRecordId: string
): Promise<void> {
  const existing = await db
    .prepare(
      `SELECT rule_key FROM alert_rules
       WHERE organization_id = ? AND cf_account_record_id = ? AND app_id IS NULL`
    )
    .bind(organizationId, cfAccountRecordId)
    .all<{ rule_key: string }>();

  const existingKeys = new Set(existing.results.map((r) => r.rule_key));
  const now = nowIso();
  const statements: D1PreparedStatement[] = [];

  for (const rule of DEFAULT_ALERT_RULES) {
    if (existingKeys.has(rule.rule_key)) continue;
    statements.push(
      db
        .prepare(
          `INSERT INTO alert_rules (
             id, organization_id, cf_account_record_id, app_id, rule_key, name, description,
             metric_target, threshold_value, window_minutes, severity, is_enabled, config_json, created_at, updated_at
           ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
        )
        .bind(
          crypto.randomUUID(),
          organizationId,
          cfAccountRecordId,
          rule.rule_key,
          rule.name,
          rule.description,
          rule.metric_target,
          rule.threshold_value,
          rule.window_minutes,
          rule.severity,
          JSON.stringify(rule.config),
          now,
          now
        )
    );
  }

  if (statements.length > 0) {
    await db.batch(statements);
  }
}

function normalizeToken(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]/g, '');
}

/**
 * Heuristic fallback (Confidence: Medium): matches a resource name against
 * candidate Worker script names via prefix/suffix/substring matching.
 * Returns the longest matching script name to avoid overly-short false matches.
 */
export function matchResourceByHeuristic(
  resourceName: string,
  scriptNames: string[]
): string | null {
  const resLower = resourceName.toLowerCase();
  const resNorm = normalizeToken(resourceName);
  if (resNorm.length < 3) return null;

  let bestScript: string | null = null;
  let bestScore = 0;

  for (const script of scriptNames) {
    const scriptLower = script.toLowerCase();
    const scriptNorm = normalizeToken(script);
    if (scriptNorm.length < 3) continue;

    // Exact prefix or suffix with separator (e.g. api-gateway -> api-gateway-db)
    const isDelimitedMatch =
      resLower === scriptLower ||
      resLower.startsWith(`${scriptLower}-`) ||
      resLower.startsWith(`${scriptLower}_`) ||
      resLower.endsWith(`-${scriptLower}`) ||
      resLower.endsWith(`_${scriptLower}`) ||
      scriptLower.startsWith(`${resLower}-`) ||
      scriptLower.startsWith(`${resLower}_`);

    const isSubstringMatch =
      isDelimitedMatch ||
      resNorm.includes(scriptNorm) ||
      (resNorm.length >= 4 && scriptNorm.includes(resNorm));

    if (!isSubstringMatch) continue;

    const score = (isDelimitedMatch ? 1000 : 0) + scriptNorm.length;
    if (score > bestScore) {
      bestScore = score;
      bestScript = script;
    }
  }

  return bestScript;
}

interface BindingIndex {
  d1ById: Map<string, { script: string; bindingName: string }>;
  r2ByName: Map<string, { script: string; bindingName: string }>;
  doByNamespaceId: Map<string, { script: string; bindingName: string }>;
  doByClassAndScript: Map<string, { script: string; bindingName: string }>;
  aiByScript: Map<string, string>;
}

function buildBindingIndex(
  workers: Array<{ id: string; bindings?: CfWorkerBinding[] }>
): BindingIndex {
  const index: BindingIndex = {
    d1ById: new Map(),
    r2ByName: new Map(),
    doByNamespaceId: new Map(),
    doByClassAndScript: new Map(),
    aiByScript: new Map(),
  };

  for (const w of workers) {
    for (const b of w.bindings || []) {
      const bType = (b.type || '').toLowerCase();
      if (bType === 'd1' && b.id) {
        index.d1ById.set(b.id, { script: w.id, bindingName: b.name });
      } else if (bType === 'r2_bucket' && b.bucket_name) {
        index.r2ByName.set(b.bucket_name, { script: w.id, bindingName: b.name });
      } else if (bType === 'durable_object_namespace') {
        if (b.namespace_id) {
          index.doByNamespaceId.set(b.namespace_id, { script: w.id, bindingName: b.name });
        }
        if (b.class_name) {
          const targetScript = b.script_name || w.id;
          index.doByClassAndScript.set(`${targetScript}::${b.class_name}`, {
            script: w.id,
            bindingName: b.name,
          });
        }
      } else if (bType === 'ai') {
        index.aiByScript.set(w.id, b.name || 'AI');
      }
    }
  }

  return index;
}

export async function runAccountDiscovery(
  db: D1Database,
  env: Env,
  account: CloudflareAccountWithSecret,
  fetchFn?: typeof fetch
): Promise<DiscoverySummary> {
  const startedAt = nowIso();
  const bucketTs = Math.floor(Date.now() / 1000 / 900) * 900;

  let token: string;
  try {
    token = await decryptSecret(account.encrypted_token, account.token_iv, env.TOKEN_ENCRYPTION_KEY);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'failed to decrypt API token';
    await db
      .prepare(`UPDATE cloudflare_accounts SET token_status = 'error', last_error = ?, updated_at = ? WHERE id = ?`)
      .bind(msg, nowIso(), account.id)
      .run();
    throw new Error(msg);
  }

  const client = new CloudflareClient(token, fetchFn);
  const scan = await client.scanAccount(account.cf_account_id);
  const now = nowIso();

  // Preserve existing applications & manual resource assignments.
  const existingAppsRes = await db
    .prepare(
      `SELECT id, script_name, is_shared_bucket, status FROM applications WHERE cf_account_record_id = ?`
    )
    .bind(account.id)
    .all<{ id: string; script_name: string; is_shared_bucket: number; status: string }>();

  const appIdByScript = new Map<string, string>();
  for (const row of existingAppsRes.results) {
    appIdByScript.set(row.script_name, row.id);
  }

  const existingResourcesRes = await db
    .prepare(
      `SELECT id, resource_type, resource_id, app_id, match_confidence FROM discovered_resources WHERE cf_account_record_id = ?`
    )
    .bind(account.id)
    .all<{
      id: string;
      resource_type: string;
      resource_id: string;
      app_id: string | null;
      match_confidence: string;
    }>();

  const existingResourceMap = new Map<
    string,
    { id: string; app_id: string | null; match_confidence: string }
  >();
  for (const r of existingResourcesRes.results) {
    existingResourceMap.set(`${r.resource_type}::${r.resource_id}`, {
      id: r.id,
      app_id: r.app_id,
      match_confidence: r.match_confidence,
    });
  }

  const statements: D1PreparedStatement[] = [];
  const activeScripts = new Set<string>();
  const workerScriptNames = scan.workers.map((w) => w.id);

  // 1. Primary Anchor: register each Worker script as an Application.
  for (const worker of scan.workers) {
    activeScripts.add(worker.id);
    const existingAppId = appIdByScript.get(worker.id);
    const appId = existingAppId || crypto.randomUUID();
    appIdByScript.set(worker.id, appId);

    const routes = scan.routesByScript[worker.id] || [];
    const customDomains = scan.customDomainsByScript[worker.id] || [];

    if (existingAppId) {
      statements.push(
        db
          .prepare(
            `UPDATE applications
             SET status = 'active', routes_json = ?, custom_domains_json = ?,
                 cf_created_at = COALESCE(?, cf_created_at),
                 cf_modified_at = COALESCE(?, cf_modified_at),
                 last_seen_at = ?, updated_at = ?
             WHERE id = ?`
          )
          .bind(
            JSON.stringify(routes),
            JSON.stringify(customDomains),
            worker.created_on ?? null,
            worker.modified_on ?? null,
            now,
            now,
            appId
          )
      );
    } else {
      statements.push(
        db
          .prepare(
            `INSERT INTO applications (
               id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket,
               status, routes_json, custom_domains_json, cf_created_at, cf_modified_at,
               last_seen_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, 0, 'active', ?, ?, ?, ?, ?, ?, ?)`
          )
          .bind(
            appId,
            account.organization_id,
            account.id,
            worker.id,
            worker.id,
            JSON.stringify(routes),
            JSON.stringify(customDomains),
            worker.created_on ?? null,
            worker.modified_on ?? null,
            now,
            now,
            now
          )
      );
    }
  }

  const bindings = buildBindingIndex(scan.workers);
  const seenResourceKeys = new Set<string>();

  interface PendingResource {
    resourceType: ResourceType;
    resourceId: string;
    resourceName: string;
    targetScript: string | null;
    bindingName: string | null;
    confidence: MatchConfidence;
    metadata: Record<string, unknown>;
  }

  const pendingResources: PendingResource[] = [];

  // Worker resources themselves
  for (const worker of scan.workers) {
    pendingResources.push({
      resourceType: 'worker',
      resourceId: worker.id,
      resourceName: worker.id,
      targetScript: worker.id,
      bindingName: null,
      confidence: 'high',
      metadata: {
        created_on: worker.created_on ?? null,
        modified_on: worker.modified_on ?? null,
        routes: scan.routesByScript[worker.id] || [],
        custom_domains: scan.customDomainsByScript[worker.id] || [],
        zone_ids: scan.zoneIdsByScript[worker.id] || [],
      },
    });

    // Workers AI binding resource
    const aiBinding = bindings.aiByScript.get(worker.id);
    if (aiBinding) {
      pendingResources.push({
        resourceType: 'ai',
        resourceId: `ai:${worker.id}`,
        resourceName: `Workers AI (${aiBinding})`,
        targetScript: worker.id,
        bindingName: aiBinding,
        confidence: 'high',
        metadata: { script_name: worker.id },
      });
    }
  }

  // D1 Databases: Direct binding -> Heuristic -> Shared bucket
  for (const d1 of scan.d1Databases) {
    const direct = bindings.d1ById.get(d1.uuid);
    let targetScript: string | null = null;
    let bindingName: string | null = null;
    let confidence: MatchConfidence = 'low';

    if (direct) {
      targetScript = direct.script;
      bindingName = direct.bindingName;
      confidence = 'high';
    } else {
      const heuristic = matchResourceByHeuristic(d1.name, workerScriptNames);
      if (heuristic) {
        targetScript = heuristic;
        confidence = 'medium';
      }
    }

    pendingResources.push({
      resourceType: 'd1',
      resourceId: d1.uuid,
      resourceName: d1.name,
      targetScript,
      bindingName,
      confidence,
      metadata: {
        file_size: d1.file_size ?? null,
        num_tables: d1.num_tables ?? null,
        version: d1.version ?? null,
        created_at: d1.created_at ?? null,
      },
    });
  }

  // R2 Buckets: Direct binding -> Heuristic -> Shared bucket
  for (const bucket of scan.r2Buckets) {
    const direct = bindings.r2ByName.get(bucket.name);
    let targetScript: string | null = null;
    let bindingName: string | null = null;
    let confidence: MatchConfidence = 'low';

    if (direct) {
      targetScript = direct.script;
      bindingName = direct.bindingName;
      confidence = 'high';
    } else {
      const heuristic = matchResourceByHeuristic(bucket.name, workerScriptNames);
      if (heuristic) {
        targetScript = heuristic;
        confidence = 'medium';
      }
    }

    pendingResources.push({
      resourceType: 'r2',
      resourceId: bucket.name,
      resourceName: bucket.name,
      targetScript,
      bindingName,
      confidence,
      metadata: {
        creation_date: bucket.creation_date ?? null,
        location: bucket.location ?? null,
        storage_class: bucket.storage_class ?? null,
      },
    });
  }

  // Durable Object Namespaces: Direct binding / owning script -> Heuristic -> Shared bucket
  for (const ns of scan.doNamespaces) {
    const directById = bindings.doByNamespaceId.get(ns.id);
    const directByClass =
      ns.script && ns.class ? bindings.doByClassAndScript.get(`${ns.script}::${ns.class}`) : undefined;
    let targetScript: string | null = null;
    let bindingName: string | null = null;
    let confidence: MatchConfidence = 'low';

    if (directById) {
      targetScript = directById.script;
      bindingName = directById.bindingName;
      confidence = 'high';
    } else if (directByClass) {
      targetScript = directByClass.script;
      bindingName = directByClass.bindingName;
      confidence = 'high';
    } else if (ns.script && appIdByScript.has(ns.script)) {
      targetScript = ns.script;
      confidence = 'high';
    } else {
      const heuristic = matchResourceByHeuristic(ns.name, workerScriptNames);
      if (heuristic) {
        targetScript = heuristic;
        confidence = 'medium';
      }
    }

    pendingResources.push({
      resourceType: 'durable_object',
      resourceId: ns.id,
      resourceName: ns.name,
      targetScript,
      bindingName,
      confidence,
      metadata: {
        script: ns.script ?? null,
        class: ns.class ?? null,
        environment: ns.environment ?? null,
      },
    });
  }

  // Zones mapped to scripts via routes/custom domains, or to Pages projects, or promoted to standalone Zone Applications
  const scriptsByZoneId = new Map<string, string[]>();
  for (const [script, zIds] of Object.entries(scan.zoneIdsByScript)) {
    for (const zId of zIds) {
      if (!scriptsByZoneId.has(zId)) scriptsByZoneId.set(zId, []);
      scriptsByZoneId.get(zId)!.push(script);
    }
  }

  // Register Cloudflare Pages projects (if accessible) as Applications and match their domains to zones
  const pagesScriptByZoneName = new Map<string, string>();
  for (const proj of scan.pagesProjects || []) {
    const pageKey = `pages:${proj.name}`;
    activeScripts.add(pageKey);
    const existingAppId = appIdByScript.get(pageKey);
    const appId = existingAppId || crypto.randomUUID();
    appIdByScript.set(pageKey, appId);

    const domains = Array.isArray(proj.domains) ? proj.domains : [];
    for (const d of domains) {
      const host = d.toLowerCase();
      pagesScriptByZoneName.set(host, pageKey);
      // Map apex domain as well (e.g. www.highpeaksaudio.com -> highpeaksaudio.com)
      const parts = host.split('.');
      if (parts.length > 2) {
        pagesScriptByZoneName.set(parts.slice(-2).join('.'), pageKey);
      }
    }

    if (existingAppId) {
      statements.push(
        db
          .prepare(
            `UPDATE applications
             SET status = 'active', custom_domains_json = ?, last_seen_at = ?, updated_at = ?
             WHERE id = ?`
          )
          .bind(JSON.stringify(domains), now, now, appId)
      );
    } else {
      statements.push(
        db
          .prepare(
            `INSERT INTO applications (
               id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket,
               status, routes_json, custom_domains_json, cf_created_at,
               last_seen_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, 0, 'active', '[]', ?, ?, ?, ?, ?)`
          )
          .bind(
            appId,
            account.organization_id,
            account.id,
            proj.name,
            pageKey,
            JSON.stringify(domains),
            proj.created_on ?? null,
            now,
            now,
            now
          )
      );
    }
  }

  for (const zone of scan.zones) {
    const attachedScripts = scriptsByZoneId.get(zone.id) || [];
    const zoneLower = zone.name.toLowerCase();
    let targetScript: string | null = null;
    let confidence: MatchConfidence = 'low';

    if (attachedScripts.length === 1) {
      targetScript = attachedScripts[0];
      confidence = 'high';
    } else if (pagesScriptByZoneName.has(zoneLower)) {
      targetScript = pagesScriptByZoneName.get(zoneLower)!;
      confidence = 'high';
    } else if (attachedScripts.length === 0) {
      // Standalone Cloudflare Zone (no Worker/Pages attached): promote to its own Application
      // so domain-level sites (like highpeaksaudio.com) get a dedicated dashboard instead of Shared Infrastructure.
      const zoneKey = `zone:${zone.id}`;
      activeScripts.add(zoneKey);
      const existingAppId = appIdByScript.get(zoneKey);
      const appId = existingAppId || crypto.randomUUID();
      appIdByScript.set(zoneKey, appId);

      if (existingAppId) {
        statements.push(
          db
            .prepare(
              `UPDATE applications
               SET name = ?, status = 'active', custom_domains_json = ?, last_seen_at = ?, updated_at = ?
               WHERE id = ?`
            )
            .bind(zone.name, JSON.stringify([zone.name]), now, now, appId)
        );
      } else {
        statements.push(
          db
            .prepare(
              `INSERT INTO applications (
                 id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket,
                 status, routes_json, custom_domains_json, last_seen_at, created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, 0, 'active', '[]', ?, ?, ?, ?)`
            )
            .bind(
              appId,
              account.organization_id,
              account.id,
              zone.name,
              zoneKey,
              JSON.stringify([zone.name]),
              now,
              now,
              now
            )
        );
      }

      targetScript = zoneKey;
      confidence = 'high';
    }

    pendingResources.push({
      resourceType: 'zone',
      resourceId: zone.id,
      resourceName: zone.name,
      targetScript,
      bindingName: null,
      confidence,
      metadata: {
        status: zone.status ?? null,
        attached_scripts: attachedScripts,
      },
    });
  }

  // 4. Shared/Unassigned Resource Bucket (created/activated whenever any resource is unassigned)
  const hasUnassigned = pendingResources.some((r) => !r.targetScript);
  let sharedAppId = appIdByScript.get(SHARED_BUCKET_SCRIPT) || null;
  if (hasUnassigned) {
    activeScripts.add(SHARED_BUCKET_SCRIPT);
    if (!sharedAppId) {
      sharedAppId = crypto.randomUUID();
      appIdByScript.set(SHARED_BUCKET_SCRIPT, sharedAppId);
      statements.push(
        db
          .prepare(
            `INSERT INTO applications (
               id, organization_id, cf_account_record_id, name, script_name, is_shared_bucket,
               status, routes_json, custom_domains_json, last_seen_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, 1, 'active', '[]', '[]', ?, ?, ?)`
          )
          .bind(
            sharedAppId,
            account.organization_id,
            account.id,
            SHARED_BUCKET_NAME,
            SHARED_BUCKET_SCRIPT,
            now,
            now,
            now
          )
      );
    } else {
      statements.push(
        db
          .prepare(`UPDATE applications SET status = 'active', last_seen_at = ?, updated_at = ? WHERE id = ?`)
          .bind(now, now, sharedAppId)
      );
    }
  }

  // Upsert discovered resources (preserving manual app_id assignments)
  for (const res of pendingResources) {
    const key = `${res.resourceType}::${res.resourceId}`;
    seenResourceKeys.add(key);

    const existing = existingResourceMap.get(key);
    let resolvedAppId = res.targetScript ? appIdByScript.get(res.targetScript) || sharedAppId : sharedAppId;
    let resolvedConfidence: MatchConfidence = res.confidence;

    if (existing && existing.match_confidence === 'manual' && existing.app_id) {
      resolvedAppId = existing.app_id;
      resolvedConfidence = 'manual';
    }

    if (existing) {
      statements.push(
        db
          .prepare(
            `UPDATE discovered_resources
             SET app_id = ?, resource_name = ?, binding_name = ?, match_confidence = ?,
                 metadata_json = ?, status = 'active', last_seen_at = ?, updated_at = ?
             WHERE id = ?`
          )
          .bind(
            resolvedAppId,
            res.resourceName,
            res.bindingName,
            resolvedConfidence,
            JSON.stringify(res.metadata),
            now,
            now,
            existing.id
          )
      );
    } else {
      statements.push(
        db
          .prepare(
            `INSERT INTO discovered_resources (
               id, organization_id, cf_account_record_id, app_id, resource_type, resource_id,
               resource_name, binding_name, match_confidence, metadata_json, status,
               last_seen_at, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?)`
          )
          .bind(
            crypto.randomUUID(),
            account.organization_id,
            account.id,
            resolvedAppId,
            res.resourceType,
            res.resourceId,
            res.resourceName,
            res.bindingName,
            resolvedConfidence,
            JSON.stringify(res.metadata),
            now,
            now,
            now
          )
      );
    }
  }

  // 5. Lifecycle State Handling: archive apps & resources that disappeared from Cloudflare
  let appsArchived = 0;
  for (const row of existingAppsRes.results) {
    if (!activeScripts.has(row.script_name) && row.status === 'active') {
      appsArchived++;
      statements.push(
        db
          .prepare(`UPDATE applications SET status = 'archived', updated_at = ? WHERE id = ?`)
          .bind(now, row.id)
      );
    }
  }

  let resourcesArchived = 0;
  for (const [key, existing] of existingResourceMap) {
    if (!seenResourceKeys.has(key)) {
      resourcesArchived++;
      statements.push(
        db
          .prepare(`UPDATE discovered_resources SET status = 'archived', updated_at = ? WHERE id = ?`)
          .bind(now, existing.id)
      );
    }
  }

  // Update account discovery metadata & log poll_run
  const mergedPermissions = { ...account.permissions, ...scan.permissions };
  statements.push(
    db
      .prepare(
        `UPDATE cloudflare_accounts
         SET permissions_json = ?, last_discovered_at = ?, last_error = ?, updated_at = ?
         WHERE id = ?`
      )
      .bind(
        JSON.stringify(mergedPermissions),
        now,
        scan.warnings.length > 0 ? scan.warnings.join('; ') : null,
        now,
        account.id
      )
  );
  statements.push(
    db
      .prepare(
        `INSERT INTO poll_runs (id, organization_id, cf_account_record_id, poller_type, bucket_ts, status, points_written, error_message, started_at, finished_at)
         VALUES (?, ?, ?, 'discovery', ?, ?, ?, ?, ?, ?)`
      )
      .bind(
        crypto.randomUUID(),
        account.organization_id,
        account.id,
        bucketTs,
        scan.warnings.length > 0 ? 'partial' : 'ok',
        pendingResources.length,
        scan.warnings.length > 0 ? scan.warnings.join('; ') : null,
        startedAt,
        now
      )
  );

  // Batch in chunks of 50 to stay well within D1 batch limits.
  for (let i = 0; i < statements.length; i += 50) {
    await db.batch(statements.slice(i, i + 50));
  }

  // Ensure default out-of-the-box alert rules exist for this account.
  await ensureDefaultAlertRules(db, account.organization_id, account.id);

  return {
    applications_active: activeScripts.size,
    applications_archived: appsArchived,
    resources_active: pendingResources.length,
    resources_archived: resourcesArchived,
    warnings: scan.warnings,
    permissions: mergedPermissions,
  };
}
