import { config } from './config.js';

const API_BASE_URL = config.apiBaseUrl;

class APIClient {
    constructor() {
        this.accessToken = null;
    }

    setAccessToken(token) {
        this.accessToken = token;
    }

    clearAccessToken() {
        this.accessToken = null;
    }

    async request(endpoint, options = {}) {
        const url = `${API_BASE_URL}${endpoint}`;
        const headers = {
            'Content-Type': 'application/json',
            'X-Timezone': Intl.DateTimeFormat().resolvedOptions().timeZone,
            ...options.headers,
        };

        if (this.accessToken) {
            headers['Authorization'] = `Bearer ${this.accessToken}`;
        }

        const response = await fetch(url, {
            ...options,
            headers,
            credentials: 'include',
        });

        if (response.status === 204) {
            return null;
        }

        const data = await response.json();
        if (!response.ok) {
            throw new Error(data.error || 'Request failed');
        }
        return data;
    }

    // Auth
    async register(data) {
        const result = await this.request('/auth/register', {
            method: 'POST',
            body: JSON.stringify(data),
        });
        this.setAccessToken(result.access_token);
        return result;
    }

    async login(email, password) {
        const data = await this.request('/auth/login', {
            method: 'POST',
            body: JSON.stringify({ email, password }),
        });
        this.setAccessToken(data.access_token);
        return data;
    }

    async refresh() {
        try {
            const data = await this.request('/auth/refresh', { method: 'POST' });
            this.setAccessToken(data.access_token);
            return data;
        } catch (error) {
            this.clearAccessToken();
            throw error;
        }
    }

    async logout() {
        try {
            await this.request('/auth/logout', { method: 'POST' });
        } finally {
            this.clearAccessToken();
        }
    }

    async getMe() {
        return this.request('/auth/me');
    }

    async changePassword(currentPassword, newPassword) {
        return this.request('/auth/password', {
            method: 'PUT',
            body: JSON.stringify({
                current_password: currentPassword,
                new_password: newPassword,
            }),
        });
    }

    // Cloudflare Accounts
    async getAccounts() {
        return this.request('/accounts');
    }

    async getAccount(id) {
        return this.request(`/accounts/${id}`);
    }

    async createAccount(data) {
        return this.request('/accounts', { method: 'POST', body: JSON.stringify(data) });
    }

    async updateAccount(id, data) {
        return this.request(`/accounts/${id}`, { method: 'PUT', body: JSON.stringify(data) });
    }

    async deleteAccount(id) {
        return this.request(`/accounts/${id}`, { method: 'DELETE' });
    }

    async verifyAccount(id) {
        return this.request(`/accounts/${id}/verify`, { method: 'POST' });
    }

    async discoverAccount(id) {
        return this.request(`/accounts/${id}/discover`, { method: 'POST' });
    }

    async pollAccount(id, tier = 'all') {
        return this.request(`/accounts/${id}/poll?tier=${encodeURIComponent(tier)}`, {
            method: 'POST',
        });
    }

    // Applications & Dashboards
    async getApplications(params = {}) {
        const qs = new URLSearchParams();
        if (params.account_id) qs.set('account_id', params.account_id);
        if (params.include_archived) qs.set('include_archived', 'true');
        const suffix = qs.toString() ? `?${qs}` : '';
        return this.request(`/applications${suffix}`);
    }

    async getApplication(id) {
        return this.request(`/applications/${id}`);
    }

    async getApplicationDashboard(id, timeframe = '1h') {
        return this.request(`/applications/${id}/dashboard?timeframe=${encodeURIComponent(timeframe)}`);
    }

    async getApplicationAiSummary(id, timeframe = '1h', refresh = false) {
        const qs = new URLSearchParams({ timeframe });
        if (refresh) qs.set('refresh', 'true');
        return this.request(`/applications/${id}/ai-summary?${qs}`);
    }

    async getApplicationLogs(id, params = {}) {
        const qs = new URLSearchParams();
        if (params.timeframe) qs.set('timeframe', params.timeframe);
        if (params.level) qs.set('level', params.level);
        if (params.search) qs.set('search', params.search);
        if (params.limit) qs.set('limit', String(params.limit));
        const suffix = qs.toString() ? `?${qs}` : '';
        return this.request(`/applications/${id}/logs${suffix}`);
    }

    async getApplicationLogsAiSummary(id, params = {}) {
        const qs = new URLSearchParams();
        if (params.timeframe) qs.set('timeframe', params.timeframe);
        if (params.level) qs.set('level', params.level);
        if (params.search) qs.set('search', params.search);
        if (params.limit) qs.set('limit', String(params.limit));
        const suffix = qs.toString() ? `?${qs}` : '';
        return this.request(`/applications/${id}/logs/ai-summary${suffix}`);
    }

    async reassignResource(resourceId, appId) {
        return this.request(`/applications/resources/${resourceId}/assign`, {
            method: 'PATCH',
            body: JSON.stringify({ app_id: appId }),
        });
    }

    // Alerts & Rules
    async getAlertRules(accountId) {
        const suffix = accountId ? `?account_id=${encodeURIComponent(accountId)}` : '';
        return this.request(`/alerts/rules${suffix}`);
    }

    async updateAlertRule(id, data) {
        return this.request(`/alerts/rules/${id}`, { method: 'PUT', body: JSON.stringify(data) });
    }

    async getAlertEvents(params = {}) {
        const qs = new URLSearchParams();
        if (params.status) qs.set('status', params.status);
        if (params.severity) qs.set('severity', params.severity);
        if (params.app_id) qs.set('app_id', params.app_id);
        const suffix = qs.toString() ? `?${qs}` : '';
        return this.request(`/alerts/events${suffix}`);
    }

    async acknowledgeAlert(id) {
        return this.request(`/alerts/events/${id}/acknowledge`, { method: 'POST' });
    }

    async resolveAlert(id) {
        return this.request(`/alerts/events/${id}/resolve`, { method: 'POST' });
    }

    async clearResolvedAlerts() {
        return this.request('/alerts/events', { method: 'DELETE' });
    }

    async evaluateAlerts() {
        return this.request('/alerts/evaluate', { method: 'POST' });
    }

    // Webhooks
    async getWebhooks() {
        return this.request('/webhooks');
    }

    async createWebhook(data) {
        return this.request('/webhooks', { method: 'POST', body: JSON.stringify(data) });
    }

    async updateWebhook(id, data) {
        return this.request(`/webhooks/${id}`, { method: 'PUT', body: JSON.stringify(data) });
    }

    async deleteWebhook(id) {
        return this.request(`/webhooks/${id}`, { method: 'DELETE' });
    }

    async testWebhook(id) {
        return this.request(`/webhooks/${id}/test`, { method: 'POST' });
    }

    // Organization Users (org_admin)
    async getUsers() {
        return this.request('/organization/users');
    }

    async getUser(id) {
        return this.request(`/organization/users/${id}`);
    }

    async createUser(user) {
        return this.request('/organization/users', { method: 'POST', body: JSON.stringify(user) });
    }

    async updateUser(id, user) {
        return this.request(`/organization/users/${id}`, { method: 'PUT', body: JSON.stringify(user) });
    }

    async deleteUser(id) {
        return this.request(`/organization/users/${id}`, { method: 'DELETE' });
    }

    // System Admin (Organizations & Invites)
    async getOrganizations() {
        return this.request('/system/organizations');
    }

    async getOrganization(id) {
        return this.request(`/system/organizations/${id}`);
    }

    async createOrganization(org) {
        return this.request('/system/organizations', { method: 'POST', body: JSON.stringify(org) });
    }

    async updateOrganization(id, org) {
        return this.request(`/system/organizations/${id}`, { method: 'PUT', body: JSON.stringify(org) });
    }

    async deleteOrganization(id) {
        return this.request(`/system/organizations/${id}`, { method: 'DELETE' });
    }

    async getOrganizationMembers(orgId) {
        return this.request(`/system/organizations/${orgId}/members`);
    }

    async addOrganizationAdmin(orgId, data) {
        return this.request(`/system/organizations/${orgId}/admins`, {
            method: 'POST',
            body: JSON.stringify(data),
        });
    }

    async resetOrganizationMemberPassword(orgId, userId) {
        return this.request(`/system/organizations/${orgId}/members/${userId}/reset-password`, {
            method: 'POST',
        });
    }

    async setOrganizationMemberActive(orgId, userId, isActive) {
        return this.request(`/system/organizations/${orgId}/members/${userId}/status`, {
            method: 'PUT',
            body: JSON.stringify({ is_active: isActive }),
        });
    }

    async getInvites() {
        return this.request('/system/invites');
    }

    async createInvite(invite) {
        return this.request('/system/invites', { method: 'POST', body: JSON.stringify(invite) });
    }

    async revokeInvite(id) {
        return this.request(`/system/invites/${id}`, { method: 'DELETE' });
    }
}

export const api = new APIClient();
