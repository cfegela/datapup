import { api } from '../api.js';
import { auth } from '../auth.js';
import { escapeHtml, formatRelativeTime } from '../utils/formatting.js';

export async function applicationsListView() {
    const container = document.getElementById('view-container');
    const isAdmin = auth.isOrgAdmin();

    container.innerHTML = `
        <div>
            <div class="page-header">
                <h1 class="page-title">Applications</h1>
            </div>
            <div id="apps-content"><div class="loading">Loading applications...</div></div>
        </div>
    `;

    let accounts = [];
    let apps = [];

    async function load() {
        try {
            const [accts, fetchedApps] = await Promise.all([
                api.getAccounts(),
                api.getApplications(),
            ]);
            accounts = accts;
            apps = fetchedApps;

            if (accounts.length === 0) {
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

            renderTable();
        } catch (error) {
            container.querySelector('#apps-content').innerHTML = `
                <div class="card"><p style="color: var(--danger);">Failed to load applications: ${escapeHtml(error.message)}</p></div>
            `;
        }
    }

    function renderTable() {
        const contentEl = container.querySelector('#apps-content');

        if (apps.length === 0) {
            contentEl.innerHTML = `
                <div class="card">
                    <div class="empty-state">
                        <h2>No applications discovered yet</h2>
                        <p>Try running Auto-Discovery on your Cloudflare account.</p>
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
                            ${apps.map(app => `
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
