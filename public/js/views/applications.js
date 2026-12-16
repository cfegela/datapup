import { api } from '../api.js';
import { auth } from '../auth.js';
import { escapeHtml, formatRelativeTime } from '../utils/formatting.js';
import { sortByLabel } from '../utils/helpers.js';

export async function applicationsListView() {
    const container = document.getElementById('view-container');
    const isAdmin = auth.isOrgAdmin();

    container.innerHTML = `
        <div>
            <div class="page-header">
                <div>
                    <h1 class="page-title">Applications</h1>
                    <p class="page-subtitle">Auto-discovered Cloudflare Workers and bound infrastructure across your organization</p>
                </div>
                <div class="actions">
                    ${isAdmin ? '<a href="/accounts/new" class="btn btn-primary">Link Cloudflare Account</a>' : ''}
                </div>
            </div>
            <div id="apps-summary"></div>
            <div id="apps-filters" class="filter-bar"></div>
            <div id="apps-content"><div class="loading">Loading applications...</div></div>
        </div>
    `;

    let selectedAccountId = '';
    let selectedAppId = '';
    let includeArchived = false;
    let accounts = [];
    let apps = [];

    async function load() {
        try {
            const [accts, fetchedApps, openAlerts] = await Promise.all([
                api.getAccounts(),
                api.getApplications({ account_id: selectedAccountId || undefined, include_archived: includeArchived }),
                api.getAlertEvents({ status: 'firing' }),
            ]);
            accounts = accts;
            apps = fetchedApps;
            if (selectedAppId && !apps.some(a => a.id === selectedAppId)) {
                selectedAppId = '';
            }

            const activeApps = apps.filter(a => a.status === 'active');
            const totalResources = activeApps.reduce((sum, a) => {
                const counts = a.resource_counts || {};
                return sum + Object.values(counts).reduce((s, n) => s + n, 0);
            }, 0);

            container.querySelector('#apps-summary').innerHTML = `
                <div class="kpi-grid">
                    <div class="kpi-card">
                        <div class="kpi-label">Cloudflare Accounts</div>
                        <div class="kpi-value is-primary">${accounts.length}</div>
                        <div class="kpi-sub">${accounts.filter(a => a.token_status === 'valid').length} verified</div>
                    </div>
                    <div class="kpi-card">
                        <div class="kpi-label">Active Applications</div>
                        <div class="kpi-value">${activeApps.length}</div>
                        <div class="kpi-sub">Auto-discovered Workers</div>
                    </div>
                    <div class="kpi-card">
                        <div class="kpi-label">Bound Resources</div>
                        <div class="kpi-value">${totalResources}</div>
                        <div class="kpi-sub">Workers, D1, R2, DO, AI, Zones</div>
                    </div>
                    <div class="kpi-card">
                        <div class="kpi-label">Firing Alerts</div>
                        <div class="kpi-value ${openAlerts.length > 0 ? 'is-danger' : 'is-success'}">${openAlerts.length}</div>
                        <div class="kpi-sub"><a href="/alerts" style="color: var(--primary); text-decoration: none;">View alert feed &rarr;</a></div>
                    </div>
                </div>
            `;

            if (accounts.length === 0) {
                container.querySelector('#apps-filters').innerHTML = '';
                container.querySelector('#apps-content').innerHTML = `
                    <div class="card">
                        <div class="empty-state">
                            <div class="empty-state-icon">🐶</div>
                            <h2>Connect your first Cloudflare account</h2>
                            <p style="max-width: 520px; margin: 0.5rem auto 1.25rem;">
                                Provide a scoped, read-only Cloudflare API Token once. Datapup verifies GraphQL Analytics permissions,
                                auto-discovers your Workers, D1 databases, R2 buckets, Durable Objects, and Zones, and provisions dashboards automatically.
                            </p>
                            ${isAdmin
                                ? '<a href="/accounts/new" class="btn btn-primary">Link Cloudflare Account</a>'
                                : '<p style="font-size: 0.875rem;">Ask an Org Admin to link a Cloudflare account.</p>'}
                        </div>
                    </div>
                `;
                return;
            }

            renderFilters();
            renderTable();
        } catch (error) {
            container.querySelector('#apps-content').innerHTML = `
                <div class="card"><p style="color: var(--danger);">Failed to load applications: ${escapeHtml(error.message)}</p></div>
            `;
        }
    }

    function renderFilters() {
        const filtersEl = container.querySelector('#apps-filters');
        const sortedAccounts = sortByLabel(accounts, a => a.name);
        const sortedApps = sortByLabel(apps, a => a.name);
        filtersEl.innerHTML = `
            <select id="account-filter" class="form-select">
                <option value="">All Accounts (${accounts.length})</option>
                ${sortedAccounts.map(a => `<option value="${a.id}" ${selectedAccountId === a.id ? 'selected' : ''}>${escapeHtml(a.name)}</option>`).join('')}
            </select>
            <select id="app-filter" class="form-select">
                <option value="">All Applications (${apps.length})</option>
                ${sortedApps.map(a => `<option value="${a.id}" ${selectedAppId === a.id ? 'selected' : ''}>${escapeHtml(a.name)}</option>`).join('')}
            </select>
            <label style="display: inline-flex; align-items: center; gap: 0.4rem; font-size: 0.875rem; color: var(--text-secondary); cursor: pointer;">
                <input type="checkbox" id="include-archived" ${includeArchived ? 'checked' : ''}>
                Show archived
            </label>
        `;

        filtersEl.querySelector('#account-filter').addEventListener('change', (e) => {
            selectedAccountId = e.target.value;
            selectedAppId = '';
            load();
        });
        filtersEl.querySelector('#app-filter').addEventListener('change', (e) => {
            selectedAppId = e.target.value;
            renderTable();
        });
        filtersEl.querySelector('#include-archived').addEventListener('change', (e) => {
            includeArchived = e.target.checked;
            load();
        });
    }

    function renderTable() {
        const contentEl = container.querySelector('#apps-content');
        const filtered = selectedAppId ? apps.filter((app) => app.id === selectedAppId) : apps;

        if (filtered.length === 0) {
            contentEl.innerHTML = `
                <div class="card">
                    <div class="empty-state">
                        <h2>No applications match</h2>
                        <p>Try running Auto-Discovery on your Cloudflare account or adjusting filters.</p>
                        <a href="/accounts" class="btn btn-secondary" style="margin-top: 1rem;">Manage Cloudflare Accounts</a>
                    </div>
                </div>
            `;
            return;
        }

        contentEl.innerHTML = `
            <div class="card">
                <div class="table-container">
                    <table>
                        <thead>
                            <tr>
                                <th>Application</th>
                                <th>Account</th>
                                <th>Alerts</th>
                                <th>Last Seen</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${filtered.map(app => `
                                    <tr>
                                        <td data-label="Application">
                                            <a href="/applications/${app.id}" style="color: var(--primary); font-weight: 600; text-decoration: none;">
                                                ${escapeHtml(app.name)}
                                            </a>
                                            ${app.is_shared_bucket ? ' <span class="badge badge-cancelled">Shared Bucket</span>' : ''}
                                            ${app.status === 'archived' ? ' <span class="badge badge-closed">Archived</span>' : ''}
                                        </td>
                                        <td data-label="Account">${escapeHtml(app.account_name || '-')}</td>
                                        <td data-label="Alerts">
                                            ${(app.firing_alerts ?? 0) > 0
                                                ? `<span class="badge badge-danger">${app.firing_alerts} active</span>`
                                                : '<span class="badge badge-success">Healthy</span>'}
                                        </td>
                                        <td data-label="Last Seen">${formatRelativeTime(app.last_seen_at)}</td>
                                        <td data-label="Actions">
                                            <a href="/applications/${app.id}" class="btn btn-primary btn-sm">Dashboard</a>
                                        </td>
                                    </tr>
                                `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    }

    await load();
}
