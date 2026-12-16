type OrgScopedTable =
  | 'users'
  | 'cloudflare_accounts'
  | 'applications'
  | 'discovered_resources'
  | 'alert_rules'
  | 'alert_events'
  | 'webhooks';

export async function belongsToOrganization(
  db: D1Database,
  table: OrgScopedTable,
  id: string,
  organizationId: string
): Promise<boolean> {
  const notDeleted = table === 'users' ? ' AND deleted_at IS NULL' : '';
  const row = await db
    .prepare(`SELECT 1 AS ok FROM ${table} WHERE id = ? AND organization_id = ?${notDeleted}`)
    .bind(id, organizationId)
    .first<{ ok: number }>();
  return Boolean(row);
}
