import { api } from '../api.js';
import { auth } from '../auth.js';
import { escapeHtml, formatRelativeTime } from '../utils/formatting.js';

const TOKEN_MATRIX = [
    ['Account Analytics', 'Account', 'Read', 'Core telemetry across Workers, D1, R2, DO, and Workers AI via GraphQL'],
    ['Zone Analytics', 'Zone (All or Specific)', 'Read', 'Edge HTTP metrics, domain-level 404 tracking, and static asset cache telemetry'],
    ['Workers Scripts', 'Account', 'Read', 'Discover scripts, custom domains, routes, and declared environment bindings'],
    ['D1', 'Account', 'Read', 'Enumerate D1 databases, UUIDs, and metadata'],
    ['Workers R2 Storage', 'Account', 'Read', 'Enumerate R2 storage buckets and configurations'],
    ['Workers KV / Durable Objects', 'Account', 'Read', 'Discover Durable Object namespaces via DO Namespace REST endpoints'],
    ['Zones', 'Account', 'Read', 'Map incoming edge routes and custom domain hostnames to Worker applications'],
    ['Workers Observability', 'Account', 'Read', 'On-demand Live Workers Logs and deduplicated exception grouping (optional)'],
];

export async function accountsListView() {
    const container = document.getElementById('view-container');
    const isAdmin = auth.isOrgAdmin();

    container.innerHTML = `
        <div>
            <div class="page-header">
                <div>
                    <h1 class="page-title">Cloudflare Accounts</h1>
                    <p class="page-subtitle">Agentless, pull-only telemetry connections encrypted with AES-256-GCM</p>
                </div>
                ${isAdmin ? '<a href="/accounts/new" class="btn btn-primary">Link Cloudflare Account</a>' : ''}
            </div>
            <div id="accounts-status"></div>
            <div id="accounts-container"><div class="loading">Loading Cloudflare accounts...</div></div>
        </div>
    `;

    async function load() {
        try {
            const accounts = await api.getAccounts();
            const listEl = container.querySelector('#accounts-container');

            if (accounts.length === 0) {
                listEl.innerHTML = `
                    <div class="card">
                        <div class="empty-state">
                            <div class="empty-state-icon">☁️</div>
                            <h2>No Cloudflare accounts linked yet</h2>
                            <p>Link a Cloudflare account with a read-only API token to begin auto-discovery and telemetry ingestion.</p>
                            ${isAdmin ? '<a href="/accounts/new" class="btn btn-primary" style="margin-top: 1rem;">Link Cloudflare Account</a>' : ''}
                        </div>
                    </div>
                `;
                return;
            }

            listEl.innerHTML = `
                <div class="card">
                    <div class="table-container">
                        <table class="accounts-table">
                            <thead>
                                <tr>
                                    <th>Account</th>
                                    <th>Token Status</th>
                                    <th>Last Sync / Poll</th>
                                    ${isAdmin ? '<th>Actions</th>' : ''}
                                </tr>
                            </thead>
                            <tbody>
                                ${accounts.map(a => `
                                    <tr>
                                        <td data-label="Account">
                                            <strong>${escapeHtml(a.name)}</strong>
                                            ${!a.is_enabled ? ' <span class="badge badge-closed">Paused</span>' : ''}
                                            ${a.last_error ? `<div style="color: var(--danger); font-size: 0.78rem; margin-top: 0.25rem;">${escapeHtml(a.last_error)}</div>` : ''}
                                        </td>
                                        <td data-label="Token Status">
                                            <span class="badge ${a.token_status === 'valid' ? 'badge-success' : 'badge-danger'}">${escapeHtml(a.token_status)}</span>
                                        </td>
                                        <td data-label="Last Sync / Poll">
                                            <div style="font-size: 0.8rem; color: var(--text-secondary);">
                                                Discovery: ${formatRelativeTime(a.last_discovered_at)}<br>
                                                Fast Poll: ${formatRelativeTime(a.last_fast_poll_at)}<br>
                                                Slow Poll: ${formatRelativeTime(a.last_slow_poll_at)}
                                            </div>
                                        </td>
                                        ${isAdmin ? `
                                        <td data-label="Actions">
                                            <div class="actions">
                                                <button type="button" class="btn btn-secondary btn-sm" data-acct-action="discover" data-id="${a.id}">Discover</button>
                                                <button type="button" class="btn btn-secondary btn-sm" data-acct-action="poll" data-id="${a.id}">Poll Now</button>
                                                <button type="button" class="btn btn-secondary btn-sm" data-acct-action="verify" data-id="${a.id}">Verify</button>
                                                <a href="/accounts/${a.id}/edit" class="btn btn-secondary btn-sm">Edit</a>
                                                <button type="button" class="btn btn-danger btn-sm" data-acct-action="delete" data-id="${a.id}" data-name="${escapeHtml(a.name)}">Delete</button>
                                            </div>
                                        </td>` : ''}
                                    </tr>
                                `).join('')}
                            </tbody>
                        </table>
                    </div>
                </div>
            `;

            const statusEl = container.querySelector('#accounts-status');
            listEl.querySelectorAll('[data-acct-action]').forEach(btn => {
                btn.addEventListener('click', async () => {
                    const { acctAction, id, name } = btn.dataset;
                    if (acctAction === 'delete') {
                        if (!confirm(`Unlink Cloudflare account "${name}"? All discovered apps and stored metrics for this account will be deleted.`)) return;
                    }
                    const origText = btn.textContent;
                    btn.disabled = true;
                    btn.textContent = 'Working...';
                    statusEl.innerHTML = '';
                    try {
                        if (acctAction === 'discover') {
                            const res = await api.discoverAccount(id);
                            statusEl.innerHTML = `<div class="form-success">Auto-discovery complete: ${res.applications_active} active app(s), ${res.resources_active} active resource(s)${res.warnings?.length ? ` (${res.warnings.length} warning(s))` : ''}.</div>`;
                        } else if (acctAction === 'poll') {
                            const res = await api.pollAccount(id, 'all');
                            const pts = (res.fast?.points_written ?? 0) + (res.slow?.points_written ?? 0);
                            statusEl.innerHTML = `<div class="form-success">Telemetry poll complete: ${pts} metric point(s) ingested, ${res.alerts?.alerts_opened ?? 0} alert(s) opened.</div>`;
                        } else if (acctAction === 'verify') {
                            const res = await api.verifyAccount(id);
                            statusEl.innerHTML = res.token_valid && res.graphql_ok
                                ? `<div class="form-success">Token verified and GraphQL Analytics probe succeeded.</div>`
                                : `<div class="form-error">Verification failed: ${escapeHtml(res.error || 'invalid token')}</div>`;
                        } else if (acctAction === 'delete') {
                            await api.deleteAccount(id);
                            statusEl.innerHTML = `<div class="form-success">Cloudflare account unlinked.</div>`;
                        }
                        await load();
                    } catch (err) {
                        statusEl.innerHTML = `<div class="form-error">${escapeHtml(err.message)}</div>`;
                        btn.disabled = false;
                        btn.textContent = origText;
                    }
                });
            });
        } catch (error) {
            container.querySelector('#accounts-container').innerHTML = `
                <div class="card"><p style="color: var(--danger);">Failed to load accounts: ${escapeHtml(error.message)}</p></div>
            `;
        }
    }

    await load();
}

export async function accountFormView(params, modal) {
    const container = modal.body;
    const [id, action] = params;
    const isEdit = action === 'edit';

    let account = null;
    if (isEdit && id) {
        container.innerHTML = '<div class="loading">Loading account...</div>';
        try {
            account = await api.getAccount(id);
        } catch (error) {
            alert('Failed to load account: ' + error.message);
            modal.cancel();
            return;
        }
    }

    container.innerHTML = `
        <form id="account-form">
            <div class="card">
                <h2 class="card-header">Cloudflare Credentials</h2>
                <div class="form-group">
                    <label class="form-label" for="name">Display Name *</label>
                    <input type="text" id="name" class="form-input" required maxlength="100"
                        placeholder="e.g., Production Cloudflare" value="${account ? escapeHtml(account.name) : ''}">
                </div>
                ${isEdit ? `
                <div class="form-group">
                    <label class="form-label" for="cf_account_id">Cloudflare Account ID</label>
                    <input type="text" id="cf_account_id" class="form-input" readonly
                        value="${account ? escapeHtml(account.cf_account_id) : ''}"
                        style="background: var(--bg-gray); font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;">
                </div>
                ` : `
                <div class="form-group">
                    <label class="form-label" for="cf_account_id">Cloudflare Account ID *</label>
                    <input type="text" id="cf_account_id" class="form-input" required pattern="[0-9a-fA-F]{32}"
                        placeholder="32-character hex Account ID" autocomplete="off">
                </div>
                `}
                <div class="form-group" ${!isEdit ? 'style="margin-bottom: 0;"' : ''}>
                    <label class="form-label" for="api_token">${isEdit ? 'Rotate Scoped Read-Only API Token (optional)' : 'Scoped Read-Only API Token *'}</label>
                    <input type="password" id="api_token" class="form-input" ${isEdit ? '' : 'required'}
                        placeholder="${isEdit ? 'Leave blank to keep existing encrypted token' : 'Paste Cloudflare API Token'}" autocomplete="off">
                    <small style="color: var(--text-secondary);">Verified immediately via Cloudflare REST + GraphQL probe, then encrypted with AES-256-GCM.</small>
                </div>
                ${isEdit ? `
                <div class="form-group" style="margin-bottom: 0;">
                    <label style="display: flex; align-items: center; gap: 0.5rem; cursor: pointer;">
                        <input type="checkbox" id="is_enabled" ${account && account.is_enabled ? 'checked' : ''}>
                        <span>Enable scheduled polling &amp; discovery</span>
                    </label>
                </div>
                ` : ''}
                <div id="account-form-error" class="form-error" style="display: none;"></div>
            </div>

            <div class="card">
                <h2 class="card-header" style="font-size: 1rem;">Required Scoped Cloudflare API Token Permissions</h2>
                <div class="table-container">
                    <table>
                        <thead>
                            <tr>
                                <th>Permission</th>
                                <th>Context</th>
                                <th>Level</th>
                                <th>Purpose</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${TOKEN_MATRIX.map(([perm, ctx, level, purpose]) => `
                                <tr>
                                    <td data-label="Permission"><strong>${escapeHtml(perm)}</strong></td>
                                    <td data-label="Context">${escapeHtml(ctx)}</td>
                                    <td data-label="Level"><span class="badge badge-primary">${escapeHtml(level)}</span></td>
                                    <td data-label="Purpose">${escapeHtml(purpose)}</td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="card">
                <div style="display: flex; gap: 1rem;">
                    <button type="submit" class="btn btn-primary">${isEdit ? 'Update Account' : 'Verify & Link Account'}</button>
                    <button type="button" class="btn btn-secondary" data-action="close-modal">Cancel</button>
                </div>
            </div>
        </form>
    `;

    const form = container.querySelector('#account-form');
    const errEl = container.querySelector('#account-form-error');

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        errEl.style.display = 'none';
        const btn = form.querySelector('button[type="submit"]');
        btn.disabled = true;
        btn.textContent = isEdit ? 'Saving...' : 'Verifying & Discovering...';

        try {
            if (isEdit) {
                const payload = {
                    name: form.name.value.trim(),
                    is_enabled: form.is_enabled.checked,
                };
                if (form.api_token.value.trim()) {
                    payload.api_token = form.api_token.value.trim();
                }
                await api.updateAccount(id, payload);
            } else {
                await api.createAccount({
                    name: form.name.value.trim(),
                    cf_account_id: form.cf_account_id.value.trim(),
                    api_token: form.api_token.value.trim(),
                });
            }
            modal.done();
        } catch (err) {
            errEl.textContent = err.message || 'Failed to save account';
            errEl.style.display = 'block';
            btn.disabled = false;
            btn.textContent = isEdit ? 'Update Account' : 'Verify & Link Account';
        }
    });
}
