import { api } from '../api.js';
import { auth } from '../auth.js';
import { escapeHtml, formatDate, formatRelativeTime } from '../utils/formatting.js';
import { alertStatusBadgeClass, severityBadgeClass } from '../utils/helpers.js';

export async function alertsView() {
    const container = document.getElementById('view-container');
    const isAdmin = auth.isOrgAdmin();

    container.innerHTML = `
        <div>
            <div class="page-header">
                <h1 class="page-title">Alerts &amp; Webhooks</h1>
                <div class="actions">
                    ${isAdmin ? '<button type="button" class="btn btn-secondary btn-sm" id="eval-alerts-btn">Evaluate Rules Now</button>' : ''}
                    ${isAdmin ? '<a href="/webhooks/new" class="btn btn-primary btn-sm">Add Webhook</a>' : ''}
                </div>
            </div>
            <div id="alerts-notice"></div>

            <section class="manage-section" id="events-section">
                <div class="page-header" style="margin-bottom: 1rem;">
                    <h2 class="page-title" style="font-size: 1.25rem;">Alert Events</h2>
                    <div class="actions">
                        <select id="event-status-filter" class="form-select" style="width: auto; min-width: 190px;">
                            <option value="active" selected>Active (Firing &amp; Ack)</option>
                            <option value="firing">Firing</option>
                            <option value="acknowledged">Acknowledged</option>
                            <option value="resolved">Resolved (last 7d)</option>
                            <option value="">All Statuses</option>
                        </select>
                        ${isAdmin ? '<button type="button" class="btn btn-secondary btn-sm" id="clear-resolved-btn">Clear Resolved</button>' : ''}
                    </div>
                </div>
                <div id="events-container"><div class="loading">Loading alert events...</div></div>
            </section>

            <section class="manage-section" id="rules-section">
                <h2 class="page-title" style="font-size: 1.25rem; margin-bottom: 1rem;">Alert Rules</h2>
                <div id="rules-container"><div class="loading">Loading alert rules...</div></div>
            </section>

            <section class="manage-section" id="webhooks-section">
                <div class="page-header" style="margin-bottom: 1rem;">
                    <h2 class="page-title" style="font-size: 1.25rem;">Outbound Webhooks</h2>
                    ${isAdmin ? '<a href="/webhooks/new" class="btn btn-primary btn-sm">Add Webhook</a>' : ''}
                </div>
                <div id="webhooks-container"><div class="loading">Loading webhooks...</div></div>
            </section>
        </div>
    `;

    let statusFilter = 'active';
    const noticeEl = container.querySelector('#alerts-notice');

    container.querySelector('#event-status-filter').addEventListener('change', (e) => {
        statusFilter = e.target.value;
        loadEvents();
    });

    const clearResolvedBtn = container.querySelector('#clear-resolved-btn');
    if (clearResolvedBtn) {
        clearResolvedBtn.addEventListener('click', async () => {
            if (!confirm('Clear all resolved alert events for this organization? Active alerts will not be affected.')) {
                return;
            }
            clearResolvedBtn.disabled = true;
            clearResolvedBtn.textContent = 'Clearing...';
            try {
                const res = await api.clearResolvedAlerts();
                const count = res?.deleted ?? 0;
                noticeEl.innerHTML = `<div class="form-success">Cleared ${count} resolved alert event${count === 1 ? '' : 's'}.</div>`;
                await loadEvents();
            } catch (err) {
                noticeEl.innerHTML = `<div class="form-error">${escapeHtml(err.message)}</div>`;
            } finally {
                clearResolvedBtn.disabled = false;
                clearResolvedBtn.textContent = 'Clear Resolved';
            }
        });
    }

    const evalBtn = container.querySelector('#eval-alerts-btn');
    if (evalBtn) {
        evalBtn.addEventListener('click', async () => {
            evalBtn.disabled = true;
            evalBtn.textContent = 'Evaluating...';
            try {
                const res = await api.evaluateAlerts();
                noticeEl.innerHTML = `<div class="form-success">Evaluated ${res.rules_evaluated} rule(s): ${res.alerts_opened} opened, ${res.alerts_resolved} resolved, ${res.webhooks_sent} webhook(s) dispatched.</div>`;
                await Promise.all([loadEvents(), loadWebhooks()]);
            } catch (err) {
                noticeEl.innerHTML = `<div class="form-error">${escapeHtml(err.message)}</div>`;
            } finally {
                evalBtn.disabled = false;
                evalBtn.textContent = 'Evaluate Rules Now';
            }
        });
    }

    async function loadEvents() {
        const el = container.querySelector('#events-container');
        try {
            const events = await api.getAlertEvents({ status: statusFilter || undefined });
            if (events.length === 0) {
                el.innerHTML = `
                    <div class="card">
                        <div class="empty-state" style="padding: 2rem 1rem;">
                            <h2>No alert events</h2>
                            <p>All monitored Cloudflare resources are operating within configured thresholds.</p>
                        </div>
                    </div>
                `;
                return;
            }

            el.innerHTML = `
                <div class="card">
                    <div class="table-container">
                        <table>
                            <thead>
                                <tr>
                                    <th>Severity</th>
                                    <th>Status</th>
                                    <th>Summary</th>
                                    <th>Application / Resource</th>
                                    <th>Triggered</th>
                                    ${isAdmin ? '<th>Actions</th>' : ''}
                                </tr>
                            </thead>
                            <tbody>
                                ${events.map(ev => `
                                    <tr>
                                        <td data-label="Severity"><span class="badge ${severityBadgeClass(ev.severity)}">${escapeHtml(ev.severity)}</span></td>
                                        <td data-label="Status"><span class="badge ${alertStatusBadgeClass(ev.status)}">${escapeHtml(ev.status)}</span></td>
                                        <td data-label="Summary">
                                            <strong>${escapeHtml(ev.rule_name || ev.rule_key)}</strong><br>
                                            <span style="color: var(--text-secondary);">${escapeHtml(ev.summary)}</span>
                                        </td>
                                        <td data-label="Application / Resource">
                                            ${ev.app_id ? `<a href="/applications/${ev.app_id}" style="color: var(--primary);">${escapeHtml(ev.app_name || 'App')}</a><br>` : ''}
                                            <code class="code-snippet">${escapeHtml(ev.resource_type)}:${escapeHtml(ev.resource_id)}</code>
                                        </td>
                                        <td data-label="Triggered">${formatRelativeTime(ev.triggered_at)}<br><small style="color: var(--text-secondary);">${formatDate(ev.triggered_at)}</small></td>
                                        ${isAdmin ? `
                                        <td data-label="Actions">
                                            <div class="actions">
                                                ${ev.status === 'firing' ? `<button type="button" class="btn btn-secondary btn-sm" data-ev-action="ack" data-id="${ev.id}">Acknowledge</button>` : ''}
                                                ${ev.status !== 'resolved' ? `<button type="button" class="btn btn-primary btn-sm" data-ev-action="resolve" data-id="${ev.id}">Resolve</button>` : ''}
                                            </div>
                                        </td>` : ''}
                                    </tr>
                                `).join('')}
                            </tbody>
                        </table>
                    </div>
                </div>
            `;

            el.querySelectorAll('[data-ev-action]').forEach(btn => {
                btn.addEventListener('click', async () => {
                    btn.disabled = true;
                    try {
                        if (btn.dataset.evAction === 'ack') await api.acknowledgeAlert(btn.dataset.id);
                        else await api.resolveAlert(btn.dataset.id);
                        await loadEvents();
                    } catch (err) {
                        alert(err.message);
                        btn.disabled = false;
                    }
                });
            });
        } catch (err) {
            el.innerHTML = `<div class="card"><p style="color: var(--danger);">${escapeHtml(err.message)}</p></div>`;
        }
    }

    async function loadRules() {
        const el = container.querySelector('#rules-container');
        try {
            const rules = await api.getAlertRules();
            if (rules.length === 0) {
                el.innerHTML = `<div class="card"><p style="color: var(--text-secondary);">Default alert rules are automatically provisioned when you link a Cloudflare account.</p></div>`;
                return;
            }

            el.innerHTML = `
                <div class="card">
                    <div class="table-container">
                        <table>
                            <thead>
                                <tr>
                                    <th>Rule</th>
                                    <th>Threshold</th>
                                    <th>Window</th>
                                    <th>Severity</th>
                                    <th>Enabled</th>
                                    ${isAdmin ? '<th>Actions</th>' : ''}
                                </tr>
                            </thead>
                            <tbody>
                                ${rules.map(r => `
                                    <tr>
                                        <td data-label="Rule">
                                            <strong>${escapeHtml(r.name)}</strong> <code class="code-snippet">${escapeHtml(r.rule_key)}</code><br>
                                            <small style="color: var(--text-secondary);">${escapeHtml(r.description)}</small>
                                        </td>
                                        <td data-label="Threshold"><strong>${r.threshold_value}</strong></td>
                                        <td data-label="Window">${r.window_minutes} min</td>
                                        <td data-label="Severity"><span class="badge ${severityBadgeClass(r.severity)}">${escapeHtml(r.severity)}</span></td>
                                        <td data-label="Enabled"><span class="badge ${r.is_enabled ? 'badge-success' : 'badge-closed'}">${r.is_enabled ? 'Enabled' : 'Disabled'}</span></td>
                                        ${isAdmin ? `
                                        <td data-label="Actions">
                                            <a href="/alerts/rules/${r.id}/edit" class="btn btn-secondary btn-sm">Edit</a>
                                        </td>` : ''}
                                    </tr>
                                `).join('')}
                            </tbody>
                        </table>
                    </div>
                </div>
            `;
        } catch (err) {
            el.innerHTML = `<div class="card"><p style="color: var(--danger);">${escapeHtml(err.message)}</p></div>`;
        }
    }

    async function loadWebhooks() {
        const el = container.querySelector('#webhooks-container');
        try {
            const hooks = await api.getWebhooks();
            if (hooks.length === 0) {
                el.innerHTML = `<div class="card"><p style="color: var(--text-secondary);">No outbound webhooks configured yet. Add a Slack, Discord, or generic JSON webhook to receive alerts.</p></div>`;
                return;
            }

            el.innerHTML = `
                <div class="card">
                    <div class="table-container">
                        <table>
                            <thead>
                                <tr>
                                    <th>Webhook</th>
                                    <th>Format</th>
                                    <th>Min Severity</th>
                                    <th>Last Delivery</th>
                                    ${isAdmin ? '<th>Actions</th>' : ''}
                                </tr>
                            </thead>
                            <tbody>
                                ${hooks.map(wh => `
                                    <tr>
                                        <td data-label="Webhook">
                                            <strong>${escapeHtml(wh.name)}</strong>
                                            ${!wh.is_enabled ? ' <span class="badge badge-closed">Disabled</span>' : ''}
                                            ${wh.has_secret ? ' <span class="badge badge-primary">HMAC Signed</span>' : ''}
                                            <br><small style="color: var(--text-secondary); word-break: break-all;">${escapeHtml(wh.url)}</small>
                                        </td>
                                        <td data-label="Format"><span class="badge badge-cancelled">${escapeHtml(wh.format)}</span></td>
                                        <td data-label="Min Severity"><span class="badge ${severityBadgeClass(wh.min_severity)}">${escapeHtml(wh.min_severity)}</span></td>
                                        <td data-label="Last Delivery">
                                            ${wh.last_triggered_at
                                                ? `${wh.last_error ? `<span class="badge badge-danger">${escapeHtml(wh.last_error)}</span>` : `<span class="badge badge-success">HTTP ${wh.last_status_code}</span>`} <small style="color: var(--text-secondary);">${formatRelativeTime(wh.last_triggered_at)}</small>`
                                                : '<span style="color: var(--text-secondary);">Never</span>'}
                                        </td>
                                        ${isAdmin ? `
                                        <td data-label="Actions">
                                            <div class="actions">
                                                <button type="button" class="btn btn-secondary btn-sm" data-wh-action="test" data-id="${wh.id}">Test</button>
                                                <a href="/webhooks/${wh.id}/edit" class="btn btn-secondary btn-sm">Edit</a>
                                                <button type="button" class="btn btn-danger btn-sm" data-wh-action="delete" data-id="${wh.id}" data-name="${escapeHtml(wh.name)}">Delete</button>
                                            </div>
                                        </td>` : ''}
                                    </tr>
                                `).join('')}
                            </tbody>
                        </table>
                    </div>
                </div>
            `;

            el.querySelectorAll('[data-wh-action]').forEach(btn => {
                btn.addEventListener('click', async () => {
                    const { whAction, id, name } = btn.dataset;
                    if (whAction === 'delete' && !confirm(`Delete webhook "${name}"?`)) return;
                    btn.disabled = true;
                    try {
                        if (whAction === 'test') {
                            const res = await api.testWebhook(id);
                            noticeEl.innerHTML = `<div class="form-success">Test webhook delivered (HTTP ${res.status}).</div>`;
                        } else {
                            await api.deleteWebhook(id);
                        }
                        await loadWebhooks();
                    } catch (err) {
                        noticeEl.innerHTML = `<div class="form-error">Webhook action failed: ${escapeHtml(err.message)}</div>`;
                        btn.disabled = false;
                    }
                });
            });
        } catch (err) {
            el.innerHTML = `<div class="card"><p style="color: var(--danger);">${escapeHtml(err.message)}</p></div>`;
        }
    }

    await Promise.all([loadEvents(), loadRules(), loadWebhooks()]);
}

export async function alertRuleFormView(params, modal) {
    const container = modal.body;
    const [ruleId] = params;

    container.innerHTML = '<div class="loading">Loading alert rule...</div>';
    let rule = null;
    try {
        const rules = await api.getAlertRules();
        rule = rules.find(r => r.id === ruleId);
        if (!rule) throw new Error('Alert rule not found');
    } catch (err) {
        alert(err.message);
        modal.cancel();
        return;
    }

    container.innerHTML = `
        <form id="rule-form">
            <div class="card">
                <h2 class="card-header">${escapeHtml(rule.name)}</h2>
                <p style="color: var(--text-secondary); margin-bottom: 1rem; font-size: 0.875rem;">${escapeHtml(rule.description)}</p>
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1rem;">
                    <div class="form-group">
                        <label class="form-label" for="threshold_value">Threshold Value *</label>
                        <input type="number" step="any" min="0" id="threshold_value" class="form-input" required value="${rule.threshold_value}">
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="window_minutes">Window (minutes) *</label>
                        <input type="number" min="1" max="1440" id="window_minutes" class="form-input" required value="${rule.window_minutes}">
                    </div>
                </div>
                <div class="form-group">
                    <label class="form-label" for="severity">Severity *</label>
                    <select id="severity" class="form-select">
                        ${['critical', 'high', 'medium', 'low'].map(s => `<option value="${s}" ${rule.severity === s ? 'selected' : ''}>${s}</option>`).join('')}
                    </select>
                </div>
                <div class="form-group" style="margin-bottom: 0;">
                    <label style="display: flex; align-items: center; gap: 0.5rem; cursor: pointer;">
                        <input type="checkbox" id="is_enabled" ${rule.is_enabled ? 'checked' : ''}>
                        <span>Rule Enabled</span>
                    </label>
                </div>
            </div>
            <div class="card">
                <div style="display: flex; gap: 1rem;">
                    <button type="submit" class="btn btn-primary">Save Rule</button>
                    <button type="button" class="btn btn-secondary" data-action="close-modal">Cancel</button>
                </div>
            </div>
        </form>
    `;

    const form = container.querySelector('#rule-form');
    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const btn = form.querySelector('button[type="submit"]');
        btn.disabled = true;
        try {
            await api.updateAlertRule(ruleId, {
                threshold_value: Number(form.threshold_value.value),
                window_minutes: Number(form.window_minutes.value),
                severity: form.severity.value,
                is_enabled: form.is_enabled.checked,
            });
            modal.done();
        } catch (err) {
            alert('Failed to update rule: ' + err.message);
            btn.disabled = false;
        }
    });
}

export async function webhookFormView(params, modal) {
    const container = modal.body;
    const [id, action] = params;
    const isEdit = action === 'edit';

    let hook = null;
    if (isEdit && id) {
        container.innerHTML = '<div class="loading">Loading webhook...</div>';
        try {
            const hooks = await api.getWebhooks();
            hook = hooks.find(h => h.id === id);
            if (!hook) throw new Error('Webhook not found');
        } catch (err) {
            alert(err.message);
            modal.cancel();
            return;
        }
    }

    container.innerHTML = `
        <form id="webhook-form">
            <div class="card">
                <h2 class="card-header">Webhook Configuration</h2>
                <div class="form-group">
                    <label class="form-label" for="name">Name *</label>
                    <input type="text" id="name" class="form-input" required placeholder="e.g., Ops Slack Channel" value="${hook ? escapeHtml(hook.name) : ''}">
                </div>
                <div class="form-group">
                    <label class="form-label" for="url">Destination URL *</label>
                    <input type="url" id="url" class="form-input" required placeholder="https://hooks.slack.com/services/..." value="${hook ? escapeHtml(hook.url) : ''}">
                </div>
                <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1rem;">
                    <div class="form-group">
                        <label class="form-label" for="format">Payload Format</label>
                        <select id="format" class="form-select">
                            ${['generic', 'slack', 'discord'].map(f => `<option value="${f}" ${hook?.format === f ? 'selected' : ''}>${f}</option>`).join('')}
                        </select>
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="min_severity">Minimum Severity</label>
                        <select id="min_severity" class="form-select">
                            ${['low', 'medium', 'high', 'critical'].map(s => `<option value="${s}" ${(hook?.min_severity || 'medium') === s ? 'selected' : ''}>${s}</option>`).join('')}
                        </select>
                    </div>
                </div>
                <div class="form-group">
                    <label class="form-label" for="secret">Signing Secret (optional, HMAC-SHA256)</label>
                    <input type="password" id="secret" class="form-input" placeholder="${hook?.has_secret ? 'Leave blank to keep existing secret' : 'Optional shared secret for X-Datapup-Signature'}">
                </div>
                <div class="form-group" style="margin-bottom: 0;">
                    <label style="display: flex; align-items: center; gap: 0.5rem; cursor: pointer;">
                        <input type="checkbox" id="is_enabled" ${!hook || hook.is_enabled ? 'checked' : ''}>
                        <span>Enabled</span>
                    </label>
                </div>
            </div>
            <div class="card">
                <div style="display: flex; gap: 1rem;">
                    <button type="submit" class="btn btn-primary">${isEdit ? 'Update' : 'Create'} Webhook</button>
                    <button type="button" class="btn btn-secondary" data-action="close-modal">Cancel</button>
                </div>
            </div>
        </form>
    `;

    const form = container.querySelector('#webhook-form');
    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const data = {
            name: form.name.value.trim(),
            url: form.url.value.trim(),
            format: form.format.value,
            min_severity: form.min_severity.value,
            is_enabled: form.is_enabled.checked,
        };
        if (form.secret.value.trim()) {
            data.secret = form.secret.value.trim();
        }
        const btn = form.querySelector('button[type="submit"]');
        btn.disabled = true;
        try {
            if (isEdit) await api.updateWebhook(id, data);
            else await api.createWebhook(data);
            modal.done();
        } catch (err) {
            alert('Failed to save webhook: ' + err.message);
            btn.disabled = false;
        }
    });
}
