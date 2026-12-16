import { api } from './api.js';

class AuthManager {
    constructor() {
        this.currentUser = null;
        this.listeners = [];
        this.refreshTimer = null;
    }

    subscribe(listener) {
        this.listeners.push(listener);
        return () => {
            this.listeners = this.listeners.filter(l => l !== listener);
        };
    }

    setUser(user) {
        this.currentUser = user;
    }

    notify() {
        this.listeners.forEach(listener => listener(this.currentUser));
    }

    async init() {
        try {
            await this.refreshToken();
        } catch {
            // Not signed in
        }
    }

    async login(email, password) {
        const data = await api.login(email, password);
        this.setUser(data.user);
        this.scheduleTokenRefresh();
        this.notify();
        return data;
    }

    async logout() {
        if (this.refreshTimer) {
            clearTimeout(this.refreshTimer);
            this.refreshTimer = null;
        }
        try {
            await api.logout();
        } catch (error) {
            console.error('Logout error:', error);
        }
        this.setUser(null);
        this.notify();
    }

    async register(details) {
        const data = await api.register(details);
        this.setUser(data.user);
        this.scheduleTokenRefresh();
        this.notify();
        return data;
    }

    async refreshToken() {
        const data = await api.refresh();
        this.setUser(data.user);
        this.scheduleTokenRefresh();
        this.notify();
        return data;
    }

    scheduleTokenRefresh() {
        if (this.refreshTimer) clearTimeout(this.refreshTimer);
        this.refreshTimer = setTimeout(async () => {
            try {
                await this.refreshToken();
            } catch {
                this.setUser(null);
                this.notify();
            }
        }, 11 * 60 * 1000);
    }

    isAuthenticated() {
        return this.currentUser !== null;
    }

    isSystemAdmin() {
        return Boolean(this.currentUser && this.currentUser.role === 'system_admin');
    }

    isOrgAdmin() {
        return Boolean(this.currentUser && this.currentUser.role === 'org_admin');
    }

    hasOrganization() {
        return Boolean(this.currentUser && this.currentUser.organization_id);
    }

    homePath() {
        return this.isSystemAdmin() ? '/manage' : '/applications';
    }

    getUser() {
        return this.currentUser;
    }
}

export const auth = new AuthManager();
