import { api } from '../api.js';
import { auth } from '../auth.js';
import { router } from '../router.js';
import {
    escapeHtml,
    formatBucketLabel,
    formatBytes,
    formatCompactNumber,
    formatMs,
    formatRelativeTime,
} from '../utils/formatting.js';
import {
    confidenceBadgeClass,
    resourceTypeBadgeClass,
    resourceTypeLabel,
} from '../utils/helpers.js';

// Chart.js is vendored locally to satisfy strict CSP (script-src 'self').
export const CHART_JS_SRC = '/vendor/chart.js/chart.umd.js';

function loadChartJS() {
    return new Promise((resolve, reject) => {
        if (window.Chart) {
            resolve();
            return;
        }
        const script = document.createElement('script');
        script.src = CHART_JS_SRC;
        script.onload = resolve;
        script.onerror = reject;
        document.head.appendChild(script);
    });
}

let activeCharts = [];

function destroyCharts() {
    for (const ch of activeCharts) {
        try {
            ch.destroy();
        } catch {
            // ignore
        }
    }
    activeCharts = [];
}

function createChart(canvas, config) {
    if (!canvas || !window.Chart) return null;
    const chart = new window.Chart(canvas.getContext('2d'), config);
    activeCharts.push(chart);
    return chart;
}

const BASE_LINE_OPTIONS = {
    responsive: true,
    maintainAspectRatio: false,
    interaction: { mode: 'index', intersect: false },
    plugins: {
        legend: { position: 'bottom', labels: { boxWidth: 12, font: { size: 11 } } },
    },
    scales: {
        x: { ticks: { maxTicksLimit: 8, font: { size: 11 } }, grid: { display: false } },
        y: { beginAtZero: true, ticks: { font: { size: 11 } } },
    },
};

export async function applicationDashboardView(params) {
    const container = document.getElementById('view-container');
    const [appId] = params;
    if (!appId) {
        router.navigate('/applications');
        return;
    }

    let timeframe = '1h';
    let activeTab = 'overview';
    let logLevel = 'all';
    let logSearch = '';
    let renderSeq = 0;
    const isAdmin = auth.isOrgAdmin();

    function aiStatusBadge(status) {
        if (status === 'degraded') return '<span class="badge badge-danger">Degraded</span>';
        if (status === 'warning') return '<span class="badge badge-warning">Warning</span>';
        if (status === 'idle') return '<span class="badge badge-closed">Idle</span>';
        return '<span class="badge badge-success">Healthy</span>';
    }

    async function loadAiSummary(summaryRoot, seq, forceRefresh = false) {
        if (!summaryRoot) return;
        summaryRoot.innerHTML = `
            <div class="ai-summary-card">
                <div class="ai-summary-header">
                    <div class="ai-summary-title">AI Telemetry Summary</div>
                    <span class="ai-summary-meta">Analyzing ${escapeHtml(timeframe)} metrics...</span>
                </div>
                <p class="ai-summary-body" style="margin-bottom: 0;">Generating plain-English interpretation of current traffic, latency, database, and error telemetry...</p>
            </div>
        `;
        try {
            const ai = await api.getApplicationAiSummary(appId, timeframe, forceRefresh);
            if (seq !== renderSeq) return; // stale response after timeframe/tab change
            const insights = Array.isArray(ai.insights) ? ai.insights : [];
            summaryRoot.innerHTML = `
                <div class="ai-summary-card status-${escapeHtml(ai.status || 'healthy')}">
                    <div class="ai-summary-header">
                        <div class="ai-summary-title">
                            <span>AI Telemetry Summary</span>
                            ${aiStatusBadge(ai.status)}
                        </div>
                        <div class="ai-summary-meta">
                            <span>Updated ${formatRelativeTime(ai.generated_at)}${ai.cached ? ' (cached)' : ''}</span>
                            <button type="button" class="btn btn-secondary btn-sm" id="ai-refresh-btn">Regenerate</button>
                        </div>
                    </div>
                    <div class="ai-summary-headline">${escapeHtml(ai.headline || '')}</div>
                    <p class="ai-summary-body">${escapeHtml(ai.summary || '')}</p>
                    ${insights.length > 0 ? `
                        <ul class="ai-summary-insights">
                            ${insights.map(item => `<li>${escapeHtml(item)}</li>`).join('')}
                        </ul>
                    ` : ''}
                </div>
            `;
            const refreshBtn = summaryRoot.querySelector('#ai-refresh-btn');
            if (refreshBtn) {
                refreshBtn.addEventListener('click', () => loadAiSummary(summaryRoot, seq, true));
            }
        } catch (err) {
            if (seq !== renderSeq) return;
            summaryRoot.innerHTML = `
                <div class="ai-summary-card">
                    <div class="ai-summary-header">
                        <div class="ai-summary-title">AI Telemetry Summary</div>
                        <button type="button" class="btn btn-secondary btn-sm" id="ai-retry-btn">Retry</button>
                    </div>
                    <p class="ai-summary-body" style="margin-bottom: 0; color: var(--text-secondary);">Unable to generate AI summary right now: ${escapeHtml(err.message)}</p>
                </div>
            `;
            const retryBtn = summaryRoot.querySelector('#ai-retry-btn');
            if (retryBtn) {
                retryBtn.addEventListener('click', () => loadAiSummary(summaryRoot, seq, true));
            }
        }
    }

    function levelBadgeClass(level, outcome) {
        if (outcome && outcome !== 'ok') return 'badge-danger';
        if (level === 'error') return 'badge-danger';
        if (level === 'warn') return 'badge-warning';
        return 'badge-primary';
    }

    function formatLogTimestamp(iso) {
        if (!iso) return '-';
        try {
            return new Date(iso).toLocaleString([], {
                month: 'short',
                day: 'numeric',
                hour: '2-digit',
                minute: '2-digit',
                second: '2-digit',
            });
        } catch {
            return iso;
        }
    }

    async function renderLogsPanel(logsRoot) {
        logsRoot.innerHTML = '<div class="loading">Querying Cloudflare Workers Logs...</div>';
        try {
            const data = await api.getApplicationLogs(appId, {
                timeframe,
                level: logLevel,
                search: logSearch,
                limit: 100,
            });

            const groups = data.error_groups || [];
            const events = data.events || [];

            logsRoot.innerHTML = `
                <div class="card" style="margin-bottom: 1.25rem;">
                    <div class="filter-bar" style="margin-bottom: 0;">
                        <select id="log-level-select" class="form-select" aria-label="Log level filter">
                            <option value="all" ${logLevel === 'all' ? 'selected' : ''}>All Levels</option>
                            <option value="error" ${logLevel === 'error' ? 'selected' : ''}>Errors Only</option>
                            <option value="warn" ${logLevel === 'warn' ? 'selected' : ''}>Warnings</option>
                            <option value="exception" ${logLevel === 'exception' ? 'selected' : ''}>Uncaught Exceptions</option>
                        </select>
                        <input type="search" id="log-search-input" class="form-input" placeholder="Search log messages or paths..." value="${escapeHtml(logSearch)}" style="min-width: 260px; flex: 1;" />
                        <button type="button" id="log-refresh-btn" class="btn btn-primary btn-sm">Query Logs</button>
                    </div>
                </div>

                ${!data.available ? `
                    <div class="log-callout">
                        <strong>${data.permission_missing ? 'Workers Observability API permission required' : 'Live Workers Logs unavailable'}</strong>
                        <div>${escapeHtml(data.error || data.reason || 'Unable to query Cloudflare Workers Observability API.')}</div>
                        ${data.permission_missing ? `
                            <ul>
                                <li>In Cloudflare Dashboard &rarr; API Tokens, add <code>Account &rarr; Workers Observability &rarr; Read</code> to your token.</li>
                                <li>Ensure <code>"observability": { "enabled": true }</code> is enabled in the Worker's <code>wrangler.jsonc</code> / <code>wrangler.toml</code>.</li>
                            </ul>
                        ` : ''}
                    </div>
                ` : ''}

                ${groups.length > 0 ? `
                    <div class="card" style="margin-bottom: 1.25rem;">
                        <h3 class="card-header" style="font-size: 1rem;">Grouped Errors &amp; Exceptions (${timeframe})</h3>
                        <div class="table-container">
                            <table>
                                <thead>
                                    <tr>
                                        <th>Level / Outcome</th>
                                        <th>Error Message</th>
                                        <th>Hits</th>
                                        <th>Last Seen</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    ${groups.map(g => `
                                        <tr>
                                            <td data-label="Level / Outcome">
                                                <span class="badge ${levelBadgeClass(g.level, g.outcome)}">${escapeHtml(g.outcome && g.outcome !== 'ok' ? g.outcome : g.level)}</span>
                                            </td>
                                            <td data-label="Error Message" class="log-message-cell">
                                                ${escapeHtml(g.message)}
                                                ${g.sample_url ? `<br><small style="color: var(--text-secondary);">${escapeHtml(g.sample_url)}${g.sample_status ? ` (${g.sample_status})` : ''}</small>` : ''}
                                            </td>
                                            <td data-label="Hits"><strong>${formatCompactNumber(g.occurrence_count)}</strong></td>
                                            <td data-label="Last Seen" style="white-space: nowrap;">${formatRelativeTime(g.last_seen_at)}</td>
                                        </tr>
                                    `).join('')}
                                </tbody>
                            </table>
                        </div>
                    </div>
                ` : ''}

                ${data.available ? `
                    <div class="card">
                        <div class="dashboard-row-header" style="margin-bottom: 0.75rem;">
                            <h3 class="card-header" style="font-size: 1rem; margin: 0; border: 0; padding: 0;">Live Workers Logs (${events.length})</h3>
                            <small style="color: var(--text-secondary);">Pulled on-demand from Cloudflare &middot; Click any row to inspect JSON</small>
                        </div>
                        ${events.length === 0 ? `
                            <p style="color: var(--text-secondary); font-size: 0.875rem;">
                                No log events matched this filter in the last ${escapeHtml(timeframe)}.
                                Make sure <code>observability.enabled = true</code> is set in the Worker's Wrangler config.
                            </p>
                        ` : `
                            <div class="table-container">
                                <table>
                                    <thead>
                                        <tr>
                                            <th>Timestamp</th>
                                            <th>Level</th>
                                            <th>Event / HTTP</th>
                                            <th>Message</th>
                                            <th>Timing</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        ${events.map((ev, idx) => `
                                            <tr class="log-row" data-log-idx="${idx}">
                                                <td data-label="Timestamp" style="white-space: nowrap; font-size: 0.8rem;">${escapeHtml(formatLogTimestamp(ev.timestamp))}</td>
                                                <td data-label="Level">
                                                    <span class="badge ${levelBadgeClass(ev.level, ev.outcome)}">${escapeHtml(ev.outcome && ev.outcome !== 'ok' ? ev.outcome : ev.level)}</span>
                                                </td>
                                                <td data-label="Event / HTTP" style="white-space: nowrap; font-size: 0.8rem;">
                                                    ${ev.request_method
                                                        ? `<code class="code-snippet">${escapeHtml(ev.request_method)}${ev.response_status ? ` ${ev.response_status}` : ''}</code>`
                                                        : `<span class="badge badge-closed">${escapeHtml(ev.event_type || 'log')}</span>`}
                                                </td>
                                                <td data-label="Message" class="log-message-cell">${escapeHtml(ev.message)}</td>
                                                <td data-label="Timing" style="white-space: nowrap; font-size: 0.8rem; color: var(--text-secondary);">
                                                    ${ev.cpu_time_ms !== null ? `CPU ${formatMs(ev.cpu_time_ms)}` : ''}
                                                    ${ev.wall_time_ms !== null ? `${ev.cpu_time_ms !== null ? ' / ' : ''}Wall ${formatMs(ev.wall_time_ms)}` : (ev.cpu_time_ms === null ? '-' : '')}
                                                </td>
                                            </tr>
                                            <tr class="log-detail-row" data-log-detail="${idx}" style="display: none;">
                                                <td colspan="5"><pre class="log-json-pre">${escapeHtml(JSON.stringify(ev.details, null, 2))}</pre></td>
                                            </tr>
                                        `).join('')}
                                    </tbody>
                                </table>
                            </div>
                        `}
                    </div>
                ` : ''}
            `;

            const levelSelect = logsRoot.querySelector('#log-level-select');
            const searchInput = logsRoot.querySelector('#log-search-input');
            const refreshBtn = logsRoot.querySelector('#log-refresh-btn');

            const runQuery = () => {
                logLevel = levelSelect.value;
                logSearch = searchInput.value.trim();
                renderLogsPanel(logsRoot);
            };

            if (levelSelect) levelSelect.addEventListener('change', runQuery);
            if (refreshBtn) refreshBtn.addEventListener('click', runQuery);
            if (searchInput) {
                searchInput.addEventListener('keydown', (e) => {
                    if (e.key === 'Enter') {
                        e.preventDefault();
                        runQuery();
                    }
                });
            }

            logsRoot.querySelectorAll('.log-row').forEach(row => {
                row.addEventListener('click', () => {
                    const idx = row.dataset.logIdx;
                    const detailRow = logsRoot.querySelector(`.log-detail-row[data-log-detail="${idx}"]`);
                    if (detailRow) {
                        detailRow.style.display = detailRow.style.display === 'none' ? '' : 'none';
                    }
                });
            });
        } catch (err) {
            logsRoot.innerHTML = `<div class="card"><p style="color: var(--danger);">Failed to query live logs: ${escapeHtml(err.message)}</p></div>`;
        }
    }

    async function render() {
        const mySeq = ++renderSeq;
        destroyCharts();
        container.innerHTML = '<div class="loading">Loading application telemetry...</div>';

        try {
            await loadChartJS();
            const [dash, allAccountApps] = await Promise.all([
                api.getApplicationDashboard(appId, timeframe),
                isAdmin ? api.getApplications() : Promise.resolve([]),
            ]);

            const { application: app, summary, panels, resources } = dash;
            const isWorkerApp =
                !app.is_shared_bucket &&
                Boolean(app.script_name) &&
                !app.script_name.startsWith('pages:') &&
                !app.script_name.startsWith('zone:');
            if (!isWorkerApp && activeTab === 'logs') {
                activeTab = 'overview';
            }
            const recentErrors = panels.logs?.recent_errors || [];
            const siblingApps = allAccountApps.filter(
                (a) => a.cf_account_record_id === app.cf_account_record_id && a.status === 'active'
            );

            container.innerHTML = `
                <div>
                    <div class="page-header">
                        <div>
                            <div style="display: flex; align-items: center; gap: 0.5rem; flex-wrap: wrap;">
                                <h1 class="page-title">${escapeHtml(app.name)}</h1>
                                ${app.is_shared_bucket
                                    ? '<span class="badge badge-cancelled">Shared Infrastructure</span>'
                                    : app.script_name?.startsWith('pages:')
                                        ? '<span class="badge badge-purple">Pages App</span>'
                                        : app.script_name?.startsWith('zone:')
                                            ? '<span class="badge badge-success">Zone Site</span>'
                                            : '<span class="badge badge-primary">Worker App</span>'}
                                ${app.status === 'archived' ? '<span class="badge badge-closed">Archived</span>' : ''}
                            </div>
                            <p class="page-subtitle">
                                Account: <strong>${escapeHtml(app.account_name || app.cf_account_id || '')}</strong>
                                &middot; Last seen ${formatRelativeTime(app.last_seen_at)}
                                ${app.custom_domains?.length ? ` &middot; ${app.custom_domains.map(d => escapeHtml(d)).join(', ')}` : ''}
                            </p>
                        </div>
                        <div class="actions">
                            ${isWorkerApp ? `
                            <div class="timeframe-bar" role="tablist" aria-label="Dashboard view">
                                <button type="button" class="timeframe-btn dashboard-tab-btn ${activeTab === 'overview' ? 'active' : ''}" data-tab="overview">Overview</button>
                                <button type="button" class="timeframe-btn dashboard-tab-btn ${activeTab === 'logs' ? 'active' : ''}" data-tab="logs">Live Logs${recentErrors.length > 0 ? ` (${recentErrors.length})` : ''}</button>
                            </div>
                            ` : ''}
                            <div class="timeframe-bar" role="group" aria-label="Timeframe">
                                ${['1h', '6h', '24h', '7d'].map(tf => `
                                    <button type="button" class="timeframe-btn ${timeframe === tf ? 'active' : ''}" data-tf="${tf}">${tf}</button>
                                `).join('')}
                            </div>
                            ${isAdmin ? `<button type="button" class="btn btn-secondary btn-sm" id="poll-now-btn">Poll Now</button>` : ''}
                            <a href="/applications" class="btn btn-secondary btn-sm">All Apps</a>
                        </div>
                    </div>

                    ${activeTab === 'logs' ? `<div id="live-logs-root"></div>` : `

                    <!-- Top KPI Bar -->
                    <div class="kpi-grid">
                        <div class="kpi-card">
                            <div class="kpi-label">Total Requests (${timeframe})</div>
                            <div class="kpi-value is-primary">${formatCompactNumber(summary.total_requests)}</div>
                            <div class="kpi-sub">${formatCompactNumber(summary.total_subrequests)} subrequests</div>
                        </div>
                        <div class="kpi-card">
                            <div class="kpi-label">Error Rate</div>
                            <div class="kpi-value ${summary.error_rate_pct > 2 ? 'is-danger' : 'is-success'}">${summary.error_rate_pct.toFixed(2)}%</div>
                            <div class="kpi-sub">${formatCompactNumber(summary.total_errors)} errors</div>
                        </div>
                        <div class="kpi-card">
                            <div class="kpi-label">CPU P99 Latency</div>
                            <div class="kpi-value">${formatMs(summary.p99_cpu_ms)}</div>
                            <div class="kpi-sub">Wall P99: ${formatMs(summary.p99_wall_ms)}</div>
                        </div>
                        <div class="kpi-card">
                            <div class="kpi-label">Edge Cache Hit Ratio</div>
                            <div class="kpi-value">${summary.cache_hit_pct !== null ? `${summary.cache_hit_pct}%` : '-'}</div>
                            <div class="kpi-sub">Zone HTTP telemetry</div>
                        </div>
                        <div class="kpi-card">
                            <div class="kpi-label">Active Alerts</div>
                            <div class="kpi-value ${summary.firing_alerts > 0 ? 'is-danger' : 'is-success'}">${summary.firing_alerts}</div>
                            <div class="kpi-sub"><a href="/alerts" style="color: var(--primary); text-decoration: none;">Inspect alerts &rarr;</a></div>
                        </div>
                    </div>

                    <!-- AI Telemetry Summary (Async Non-Blocking) -->
                    <div id="ai-summary-root"></div>

                    <!-- Row 1: Core Application Health & Edge Traffic (Always Rendered) -->
                    <section class="dashboard-row" id="panel-core">
                        <div class="dashboard-row-header">
                            <h2 class="dashboard-row-title">Application Health &amp; Edge Traffic <span class="badge badge-primary">Core</span></h2>
                            <small style="color: var(--text-secondary);">Zero-traffic buckets plot at 0; unpolled windows render as gaps</small>
                        </div>
                        <div class="chart-grid">
                            <div class="chart-card">
                                <div class="chart-card-title">Traffic &amp; Error Rate</div>
                                <div class="chart-card-sub">Total Worker invocations paired with Error Rate %</div>
                                <div class="chart-canvas-wrap"><canvas id="chart-traffic-errors"></canvas></div>
                            </div>
                            <div class="chart-card">
                                <div class="chart-card-title">HTTP Response Breakdown</div>
                                <div class="chart-card-sub">Stacked 2xx, 3xx, 4xx (highlighting 404 Static Assets), and 5xx responses</div>
                                <div class="chart-canvas-wrap"><canvas id="chart-http-status"></canvas></div>
                            </div>
                            <div class="chart-card">
                                <div class="chart-card-title">Runtime Execution Latency</div>
                                <div class="chart-card-sub">CPU Time (P50/P99) vs Wall Time (P50/P99) in ms</div>
                                <div class="chart-canvas-wrap"><canvas id="chart-latency"></canvas></div>
                            </div>
                            <div class="chart-card">
                                <div class="chart-card-title">Egress Subrequests</div>
                                <div class="chart-card-sub">External fetch calls dispatched per invocation window</div>
                                <div class="chart-canvas-wrap"><canvas id="chart-subrequests"></canvas></div>
                            </div>
                        </div>
                        ${recentErrors.length > 0 ? `
                        <div class="card" style="margin-top: 1.25rem;">
                            <div class="dashboard-row-header" style="margin-bottom: 0.75rem;">
                                <h3 class="card-header" style="font-size: 1rem; margin: 0; border: 0; padding: 0;">Recent Errors &amp; Exceptions (${recentErrors.length})</h3>
                                <button type="button" class="btn btn-secondary btn-sm" id="open-error-logs-btn">Inspect Live Error Logs &rarr;</button>
                            </div>
                            <div class="table-container">
                                <table>
                                    <thead>
                                        <tr>
                                            <th>Type</th>
                                            <th>Message</th>
                                            <th>Hits</th>
                                            <th>Last Seen</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        ${recentErrors.slice(0, 5).map(g => `
                                            <tr>
                                                <td data-label="Type"><span class="badge ${levelBadgeClass(g.level, g.outcome)}">${escapeHtml(g.outcome && g.outcome !== 'ok' ? g.outcome : g.level)}</span></td>
                                                <td data-label="Message" class="log-message-cell">${escapeHtml(g.message)}</td>
                                                <td data-label="Hits"><strong>${formatCompactNumber(g.occurrence_count)}</strong></td>
                                                <td data-label="Last Seen" style="white-space: nowrap;">${formatRelativeTime(g.last_seen_at)}</td>
                                            </tr>
                                        `).join('')}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                        ` : ''}
                    </section>

                    <!-- Row 2: D1 SQL Database Panel (Conditional) -->
                    ${panels.d1.visible ? `
                    <section class="dashboard-row" id="panel-d1">
                        <div class="dashboard-row-header">
                            <h2 class="dashboard-row-title">Cloudflare D1 SQL Database <span class="badge badge-success">${panels.d1.databases.length} bound</span></h2>
                            <div class="binding-chips">
                                ${panels.d1.databases.map(d => `<code class="code-snippet">${escapeHtml(d.name)}${d.binding_name ? ` (${escapeHtml(d.binding_name)})` : ''}</code>`).join('')}
                            </div>
                        </div>
                        <div class="chart-grid">
                            <div class="chart-card">
                                <div class="chart-card-title">Query Throughput</div>
                                <div class="chart-card-sub">Read queries vs Write queries</div>
                                <div class="chart-canvas-wrap"><canvas id="chart-d1-queries"></canvas></div>
                            </div>
                            <div class="chart-card">
                                <div class="chart-card-title">Row Scan Volume</div>
                                <div class="chart-card-sub">Total Rows Read vs Rows Written (detects missing indexes)</div>
                                <div class="chart-canvas-wrap"><canvas id="chart-d1-rows"></canvas></div>
                            </div>
                            <div class="chart-card chart-card-wide">
                                <div class="chart-card-title">Latency &amp; Storage Footprint</div>
                                <div class="chart-card-sub">
                                    D1 Batch P90 latency &middot; Current Size: <strong>${formatBytes(panels.d1.latency_and_footprint.latest_size_bytes)}</strong>
                                    / ${formatBytes(panels.d1.latency_and_footprint.plan_limit_bytes)} tier limit
                                </div>
                                <div class="chart-canvas-wrap"><canvas id="chart-d1-latency"></canvas></div>
                            </div>
                        </div>
                        <div class="card" style="margin-top: 1.25rem;">
                            <h3 class="card-header" style="font-size: 1rem;">Top Inefficient D1 Queries</h3>
                            ${panels.d1.top_slow_queries.length === 0
                                ? '<p style="color: var(--text-secondary); font-size: 0.875rem;">No slow D1 queries recorded in this timeframe.</p>'
                                : `
                                <div class="table-container">
                                    <table>
                                        <thead>
                                            <tr>
                                                <th>SQL Query</th>
                                                <th>Executions</th>
                                                <th>Rows Read</th>
                                                <th>Avg Latency</th>
                                                <th>Max Latency</th>
                                            </tr>
                                        </thead>
                                        <tbody>
                                            ${panels.d1.top_slow_queries.map(q => `
                                                <tr>
                                                    <td data-label="SQL Query" class="sql-cell">${escapeHtml(q.query_text)}</td>
                                                    <td data-label="Executions">${formatCompactNumber(q.execution_count)}</td>
                                                    <td data-label="Rows Read">${formatCompactNumber(q.rows_read)}</td>
                                                    <td data-label="Avg Latency">${formatMs(q.avg_duration_ms)}</td>
                                                    <td data-label="Max Latency"><strong>${formatMs(q.max_duration_ms)}</strong></td>
                                                </tr>
                                            `).join('')}
                                        </tbody>
                                    </table>
                                </div>
                            `}
                        </div>
                    </section>
                    ` : ''}

                    <!-- Row 3: R2 Object Storage Panel (Conditional) -->
                    ${panels.r2.visible ? `
                    <section class="dashboard-row" id="panel-r2">
                        <div class="dashboard-row-header">
                            <h2 class="dashboard-row-title">Cloudflare R2 Object Storage <span class="badge badge-warning">${panels.r2.buckets.length} bound</span></h2>
                            <div class="binding-chips">
                                ${panels.r2.buckets.map(b => `<code class="code-snippet">${escapeHtml(b.name)}${b.binding_name ? ` (${escapeHtml(b.binding_name)})` : ''}</code>`).join('')}
                            </div>
                        </div>
                        <div class="chart-grid">
                            <div class="chart-card">
                                <div class="chart-card-title">Storage Footprint</div>
                                <div class="chart-card-sub">Payload: <strong>${formatBytes(panels.r2.storage_footprint.latest_payload_bytes)}</strong> &middot; Objects: <strong>${formatCompactNumber(panels.r2.storage_footprint.latest_object_count)}</strong></div>
                                <div class="chart-canvas-wrap"><canvas id="chart-r2-storage"></canvas></div>
                            </div>
                            <div class="chart-card">
                                <div class="chart-card-title">API Action Breakdown</div>
                                <div class="chart-card-sub">Class A (Put/List) vs Class B (Get/Head) operations</div>
                                <div class="chart-canvas-wrap"><canvas id="chart-r2-ops"></canvas></div>
                            </div>
                            <div class="chart-card chart-card-wide">
                                <div class="chart-card-title">Bandwidth Metrics (&ge; 100 KiB payloads)</div>
                                <div class="chart-card-sub">Ingress and Egress bytes transferred</div>
                                <div class="chart-canvas-wrap"><canvas id="chart-r2-bandwidth"></canvas></div>
                            </div>
                        </div>
                    </section>
                    ` : ''}

                    <!-- Row 4: Durable Objects Panel (Conditional) -->
                    ${panels.durable_objects.visible ? `
                    <section class="dashboard-row" id="panel-do">
                        <div class="dashboard-row-header">
                            <h2 class="dashboard-row-title">Durable Objects <span class="badge badge-purple">${panels.durable_objects.namespaces.length} bound</span></h2>
                            <div class="binding-chips">
                                ${panels.durable_objects.namespaces.map(ns => `<code class="code-snippet">${escapeHtml(ns.name)}</code>`).join('')}
                            </div>
                        </div>
                        <div class="chart-grid">
                            <div class="chart-card">
                                <div class="chart-card-title">Durable Object Invocations</div>
                                <div class="chart-card-sub">Requests and errors across namespace instances</div>
                                <div class="chart-canvas-wrap"><canvas id="chart-do-invocations"></canvas></div>
                            </div>
                            <div class="chart-card">
                                <div class="chart-card-title">Isolate Memory Tracking</div>
                                <div class="chart-card-sub">Memory consumption distributions (P50, P95, P99, P999) in MiB</div>
                                <div class="chart-canvas-wrap"><canvas id="chart-do-memory"></canvas></div>
                            </div>
                            <div class="chart-card chart-card-wide">
                                <div class="chart-card-title">Persistent Storage Growth</div>
                                <div class="chart-card-sub">Current stored bytes: <strong>${formatBytes(panels.durable_objects.storage_growth.latest_stored_bytes)}</strong></div>
                                <div class="chart-canvas-wrap"><canvas id="chart-do-storage"></canvas></div>
                            </div>
                        </div>
                    </section>
                    ` : ''}

                    <!-- Row 5: Workers AI Panel (Conditional) -->
                    ${panels.workers_ai.visible ? `
                    <section class="dashboard-row" id="panel-ai">
                        <div class="dashboard-row-header">
                            <h2 class="dashboard-row-title">Workers AI <span class="badge badge-danger">${formatCompactNumber(panels.workers_ai.neuron_burn.total_neurons)} Neurons</span></h2>
                        </div>
                        <div class="chart-grid">
                            <div class="chart-card">
                                <div class="chart-card-title">Inference Rate &amp; Reliability</div>
                                <div class="chart-card-sub">AI inference requests vs failed attempts</div>
                                <div class="chart-canvas-wrap"><canvas id="chart-ai-requests"></canvas></div>
                            </div>
                            <div class="chart-card">
                                <div class="chart-card-title">Neuron Burn Rate</div>
                                <div class="chart-card-sub">Aggregated Neurons consumed per interval</div>
                                <div class="chart-canvas-wrap"><canvas id="chart-ai-neurons"></canvas></div>
                            </div>
                        </div>
                        ${panels.workers_ai.inference.by_model.length > 0 ? `
                        <div class="card" style="margin-top: 1.25rem;">
                            <h3 class="card-header" style="font-size: 1rem;">Per-Model Breakdown</h3>
                            <div class="table-container">
                                <table>
                                    <thead>
                                        <tr>
                                            <th>Model</th>
                                            <th>Requests</th>
                                            <th>Errors</th>
                                            <th>Neurons Burned</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        ${panels.workers_ai.inference.by_model.map(m => `
                                            <tr>
                                                <td data-label="Model"><code class="code-snippet">${escapeHtml(m.model)}</code></td>
                                                <td data-label="Requests">${formatCompactNumber(m.requests)}</td>
                                                <td data-label="Errors">${formatCompactNumber(m.errors)}</td>
                                                <td data-label="Neurons Burned"><strong>${formatCompactNumber(m.neurons)}</strong></td>
                                            </tr>
                                        `).join('')}
                                    </tbody>
                                </table>
                            </div>
                        </div>
                        ` : ''}
                    </section>
                    ` : ''}

                    <!-- Topology & Attached Resources -->
                    <section class="card">
                        <h2 class="card-header">Topology &amp; Bound Resources (${resources.length})</h2>
                        <div class="table-container">
                            <table>
                                <thead>
                                    <tr>
                                        <th>Type</th>
                                        <th>Resource Name</th>
                                        <th>Binding</th>
                                        <th>Match Confidence</th>
                                        <th>Status</th>
                                        ${isAdmin && siblingApps.length > 1 ? '<th>Reassign App</th>' : ''}
                                    </tr>
                                </thead>
                                <tbody>
                                    ${resources.map(r => `
                                        <tr>
                                            <td data-label="Type"><span class="badge ${resourceTypeBadgeClass(r.resource_type)}">${escapeHtml(resourceTypeLabel(r.resource_type))}</span></td>
                                            <td data-label="Resource Name"><strong>${escapeHtml(r.resource_name)}</strong><br><small style="color: var(--text-secondary);">${escapeHtml(r.resource_id)}</small></td>
                                            <td data-label="Binding">${r.binding_name ? `<code class="code-snippet">${escapeHtml(r.binding_name)}</code>` : '-'}</td>
                                            <td data-label="Match Confidence"><span class="badge ${confidenceBadgeClass(r.match_confidence)}">${escapeHtml(r.match_confidence)}</span></td>
                                            <td data-label="Status"><span class="badge ${r.status === 'active' ? 'badge-success' : 'badge-closed'}">${escapeHtml(r.status)}</span></td>
                                            ${isAdmin && siblingApps.length > 1 ? `
                                            <td data-label="Reassign App">
                                                ${r.resource_type !== 'worker' ? `
                                                <select class="form-select reassign-select" data-resource-id="${r.id}" style="min-width: 160px; padding: 0.35rem 2rem 0.35rem 0.6rem; font-size: 0.8rem;">
                                                    ${siblingApps.map(a => `<option value="${a.id}" ${a.id === app.id ? 'selected' : ''}>${escapeHtml(a.name)}</option>`).join('')}
                                                </select>
                                                ` : '<small style="color: var(--text-secondary);">Primary anchor</small>'}
                                            </td>` : ''}
                                        </tr>
                                    `).join('')}
                                </tbody>
                            </table>
                        </div>
                    </section>
                    `}
                </div>
            `;

            // Bind controls
            container.querySelectorAll('.dashboard-tab-btn').forEach(btn => {
                btn.addEventListener('click', () => {
                    activeTab = btn.dataset.tab;
                    render();
                });
            });

            const openErrorLogsBtn = container.querySelector('#open-error-logs-btn');
            if (openErrorLogsBtn) {
                openErrorLogsBtn.addEventListener('click', () => {
                    activeTab = 'logs';
                    logLevel = 'error';
                    render();
                });
            }

            container.querySelectorAll('.timeframe-btn[data-tf]').forEach(btn => {
                btn.addEventListener('click', () => {
                    timeframe = btn.dataset.tf;
                    render();
                });
            });

            const pollBtn = container.querySelector('#poll-now-btn');
            if (pollBtn) {
                pollBtn.addEventListener('click', async () => {
                    pollBtn.disabled = true;
                    pollBtn.textContent = 'Polling...';
                    try {
                        await api.pollAccount(app.cf_account_record_id, 'all');
                        await render();
                    } catch (err) {
                        alert('Poll failed: ' + err.message);
                        pollBtn.disabled = false;
                        pollBtn.textContent = 'Poll Now';
                    }
                });
            }

            container.querySelectorAll('.reassign-select').forEach(sel => {
                sel.addEventListener('change', async () => {
                    try {
                        await api.reassignResource(sel.dataset.resourceId, sel.value);
                        await render();
                    } catch (err) {
                        alert('Reassignment failed: ' + err.message);
                    }
                });
            });

            if (activeTab === 'logs') {
                const logsRoot = container.querySelector('#live-logs-root');
                if (logsRoot) await renderLogsPanel(logsRoot);
            } else {
                renderAllCharts(dash);
                const summaryRoot = container.querySelector('#ai-summary-root');
                // Load AI interpretation asynchronously so charts render immediately
                void loadAiSummary(summaryRoot, mySeq, false);
            }
        } catch (error) {
            container.innerHTML = `
                <div class="card">
                    <p style="color: var(--danger);">Failed to load dashboard: ${escapeHtml(error.message)}</p>
                    <a href="/applications" class="btn btn-secondary" style="margin-top: 1rem;">Back to Applications</a>
                </div>
            `;
        }
    }

    function renderAllCharts(dash) {
        const { panels, timeframe: tf } = dash;
        const fastLabels = panels.core.timestamps.map(ts => formatBucketLabel(ts, tf));

        // Row 1.1: Traffic & Error Rate (Dual Axis)
        createChart(container.querySelector('#chart-traffic-errors'), {
            type: 'line',
            data: {
                labels: fastLabels,
                datasets: [
                    {
                        label: 'Requests',
                        data: panels.core.traffic_and_errors.requests,
                        borderColor: '#2563eb',
                        backgroundColor: 'rgba(37, 99, 235, 0.12)',
                        fill: true,
                        tension: 0.25,
                        spanGaps: false,
                        yAxisID: 'y',
                    },
                    {
                        label: 'Error Rate (%)',
                        data: panels.core.traffic_and_errors.error_rate_pct,
                        borderColor: '#dc2626',
                        backgroundColor: 'transparent',
                        borderWidth: 2,
                        tension: 0.25,
                        spanGaps: false,
                        yAxisID: 'y1',
                    },
                ],
            },
            options: {
                ...BASE_LINE_OPTIONS,
                scales: {
                    x: BASE_LINE_OPTIONS.scales.x,
                    y: { beginAtZero: true, position: 'left', title: { display: true, text: 'Requests' } },
                    y1: { beginAtZero: true, position: 'right', grid: { drawOnChartArea: false }, title: { display: true, text: 'Error %' } },
                },
            },
        });

        // Row 1.2: HTTP Status Breakdown (Stacked Bar)
        const http4xxOther = panels.core.http_responses.status_4xx.map((v, i) => {
            if (v === null) return null;
            const n404 = panels.core.http_responses.status_404[i] ?? 0;
            return Math.max(0, v - n404);
        });
        createChart(container.querySelector('#chart-http-status'), {
            type: 'bar',
            data: {
                labels: fastLabels,
                datasets: [
                    { label: '2xx', data: panels.core.http_responses.status_2xx, backgroundColor: '#16a34a' },
                    { label: '3xx', data: panels.core.http_responses.status_3xx, backgroundColor: '#2563eb' },
                    { label: '404 (Missing Asset)', data: panels.core.http_responses.status_404, backgroundColor: '#f59e0b' },
                    { label: 'Other 4xx', data: http4xxOther, backgroundColor: '#ea580c' },
                    { label: '5xx', data: panels.core.http_responses.status_5xx, backgroundColor: '#dc2626' },
                ],
            },
            options: {
                ...BASE_LINE_OPTIONS,
                scales: {
                    x: { stacked: true, ticks: { maxTicksLimit: 8, font: { size: 11 } }, grid: { display: false } },
                    y: { stacked: true, beginAtZero: true },
                },
            },
        });

        // Row 1.3: Latency CPU vs Wall
        createChart(container.querySelector('#chart-latency'), {
            type: 'line',
            data: {
                labels: fastLabels,
                datasets: [
                    { label: 'CPU P50 (ms)', data: panels.core.latency.cpu_p50_ms, borderColor: '#2563eb', tension: 0.25, spanGaps: false },
                    { label: 'CPU P99 (ms)', data: panels.core.latency.cpu_p99_ms, borderColor: '#1e40af', borderDash: [5, 3], tension: 0.25, spanGaps: false },
                    { label: 'Wall P50 (ms)', data: panels.core.latency.wall_p50_ms, borderColor: '#16a34a', tension: 0.25, spanGaps: false },
                    { label: 'Wall P99 (ms)', data: panels.core.latency.wall_p99_ms, borderColor: '#ea580c', borderDash: [5, 3], tension: 0.25, spanGaps: false },
                ],
            },
            options: BASE_LINE_OPTIONS,
        });

        // Row 1.4: Egress Subrequests
        createChart(container.querySelector('#chart-subrequests'), {
            type: 'line',
            data: {
                labels: fastLabels,
                datasets: [
                    {
                        label: 'Subrequests',
                        data: panels.core.subrequests,
                        borderColor: '#7c3aed',
                        backgroundColor: 'rgba(124, 58, 237, 0.12)',
                        fill: true,
                        tension: 0.25,
                        spanGaps: false,
                    },
                ],
            },
            options: BASE_LINE_OPTIONS,
        });

        // Row 2: D1 Charts
        if (panels.d1.visible) {
            const d1FastLabels = panels.d1.fast_timestamps.map(ts => formatBucketLabel(ts, tf));
            createChart(container.querySelector('#chart-d1-queries'), {
                type: 'line',
                data: {
                    labels: d1FastLabels,
                    datasets: [
                        { label: 'Read Queries', data: panels.d1.query_throughput.read_queries, borderColor: '#2563eb', tension: 0.25, spanGaps: false },
                        { label: 'Write Queries', data: panels.d1.query_throughput.write_queries, borderColor: '#ea580c', tension: 0.25, spanGaps: false },
                    ],
                },
                options: BASE_LINE_OPTIONS,
            });
            createChart(container.querySelector('#chart-d1-rows'), {
                type: 'line',
                data: {
                    labels: d1FastLabels,
                    datasets: [
                        { label: 'Rows Read', data: panels.d1.row_scans.rows_read, borderColor: '#16a34a', tension: 0.25, spanGaps: false },
                        { label: 'Rows Written', data: panels.d1.row_scans.rows_written, borderColor: '#dc2626', tension: 0.25, spanGaps: false },
                    ],
                },
                options: BASE_LINE_OPTIONS,
            });
            createChart(container.querySelector('#chart-d1-latency'), {
                type: 'line',
                data: {
                    labels: d1FastLabels,
                    datasets: [
                        {
                            label: 'Query Batch P90 (ms)',
                            data: panels.d1.latency_and_footprint.batch_p90_ms,
                            borderColor: '#2563eb',
                            backgroundColor: 'rgba(37, 99, 235, 0.1)',
                            fill: true,
                            tension: 0.25,
                            spanGaps: false,
                        },
                    ],
                },
                options: BASE_LINE_OPTIONS,
            });
        }

        // Row 3: R2 Charts
        if (panels.r2.visible) {
            const r2Labels = panels.r2.timestamps.map(ts => formatBucketLabel(ts, tf));
            const payloadMb = panels.r2.storage_footprint.payload_bytes.map(v => (v === null ? null : Number((v / (1024 * 1024)).toFixed(2))));
            createChart(container.querySelector('#chart-r2-storage'), {
                type: 'line',
                data: {
                    labels: r2Labels,
                    datasets: [
                        { label: 'Payload (MiB)', data: payloadMb, borderColor: '#2563eb', tension: 0.25, spanGaps: false, yAxisID: 'y' },
                        { label: 'Object Count', data: panels.r2.storage_footprint.object_count, borderColor: '#16a34a', tension: 0.25, spanGaps: false, yAxisID: 'y1' },
                    ],
                },
                options: {
                    ...BASE_LINE_OPTIONS,
                    scales: {
                        x: BASE_LINE_OPTIONS.scales.x,
                        y: { beginAtZero: true, position: 'left', title: { display: true, text: 'MiB' } },
                        y1: { beginAtZero: true, position: 'right', grid: { drawOnChartArea: false }, title: { display: true, text: 'Objects' } },
                    },
                },
            });
            createChart(container.querySelector('#chart-r2-ops'), {
                type: 'bar',
                data: {
                    labels: r2Labels,
                    datasets: [
                        { label: 'Class A Ops (Write/List)', data: panels.r2.api_actions.class_a_ops, backgroundColor: '#ea580c' },
                        { label: 'Class B Ops (Read)', data: panels.r2.api_actions.class_b_ops, backgroundColor: '#2563eb' },
                    ],
                },
                options: BASE_LINE_OPTIONS,
            });
            createChart(container.querySelector('#chart-r2-bandwidth'), {
                type: 'line',
                data: {
                    labels: r2Labels,
                    datasets: [
                        { label: 'Ingress (MiB)', data: panels.r2.bandwidth.ingress_bytes.map(v => (v === null ? null : Number((v / (1024 * 1024)).toFixed(2)))), borderColor: '#16a34a', tension: 0.25, spanGaps: false },
                        { label: 'Egress (MiB)', data: panels.r2.bandwidth.egress_bytes.map(v => (v === null ? null : Number((v / (1024 * 1024)).toFixed(2)))), borderColor: '#2563eb', tension: 0.25, spanGaps: false },
                    ],
                },
                options: BASE_LINE_OPTIONS,
            });
        }

        // Row 4: Durable Objects Charts
        if (panels.durable_objects.visible) {
            const doFastLabels = panels.durable_objects.fast_timestamps.map(ts => formatBucketLabel(ts, tf));
            const doSlowLabels = panels.durable_objects.slow_timestamps.map(ts => formatBucketLabel(ts, tf));
            const toMiB = (arr) => arr.map(v => (v === null ? null : Number((v / (1024 * 1024)).toFixed(2))));

            createChart(container.querySelector('#chart-do-invocations'), {
                type: 'line',
                data: {
                    labels: doFastLabels,
                    datasets: [
                        { label: 'DO Requests', data: panels.durable_objects.invocations.requests, borderColor: '#7c3aed', tension: 0.25, spanGaps: false },
                        { label: 'DO Errors', data: panels.durable_objects.invocations.errors, borderColor: '#dc2626', tension: 0.25, spanGaps: false },
                    ],
                },
                options: BASE_LINE_OPTIONS,
            });
            createChart(container.querySelector('#chart-do-memory'), {
                type: 'line',
                data: {
                    labels: doFastLabels,
                    datasets: [
                        { label: 'P50 (MiB)', data: toMiB(panels.durable_objects.isolate_memory.p50_bytes), borderColor: '#16a34a', tension: 0.25, spanGaps: false },
                        { label: 'P95 (MiB)', data: toMiB(panels.durable_objects.isolate_memory.p95_bytes), borderColor: '#2563eb', tension: 0.25, spanGaps: false },
                        { label: 'P99 (MiB)', data: toMiB(panels.durable_objects.isolate_memory.p99_bytes), borderColor: '#ea580c', tension: 0.25, spanGaps: false },
                        { label: 'P999 (MiB)', data: toMiB(panels.durable_objects.isolate_memory.p999_bytes), borderColor: '#dc2626', tension: 0.25, spanGaps: false },
                    ],
                },
                options: BASE_LINE_OPTIONS,
            });
            createChart(container.querySelector('#chart-do-storage'), {
                type: 'line',
                data: {
                    labels: doSlowLabels,
                    datasets: [
                        { label: 'Stored (MiB)', data: toMiB(panels.durable_objects.storage_growth.stored_bytes), borderColor: '#7c3aed', fill: true, backgroundColor: 'rgba(124, 58, 237, 0.12)', tension: 0.25, spanGaps: false },
                    ],
                },
                options: BASE_LINE_OPTIONS,
            });
        }

        // Row 5: Workers AI Charts
        if (panels.workers_ai.visible) {
            const aiLabels = panels.workers_ai.timestamps.map(ts => formatBucketLabel(ts, tf));
            createChart(container.querySelector('#chart-ai-requests'), {
                type: 'line',
                data: {
                    labels: aiLabels,
                    datasets: [
                        { label: 'AI Inferences', data: panels.workers_ai.inference.requests, borderColor: '#2563eb', tension: 0.25, spanGaps: false },
                        { label: 'AI Errors', data: panels.workers_ai.inference.errors, borderColor: '#dc2626', tension: 0.25, spanGaps: false },
                    ],
                },
                options: BASE_LINE_OPTIONS,
            });
            createChart(container.querySelector('#chart-ai-neurons'), {
                type: 'bar',
                data: {
                    labels: aiLabels,
                    datasets: [
                        { label: 'Neurons Burned', data: panels.workers_ai.neuron_burn.neurons, backgroundColor: '#ea580c' },
                    ],
                },
                options: BASE_LINE_OPTIONS,
            });
        }
    }

    await render();
}
