import { describe, it, expect, vi, beforeEach } from 'vitest';
import { auth } from '../auth.js';
import { manageSections } from './manage.js';

describe('manageSections role visibility', () => {
    beforeEach(() => {
        auth.setUser(null);
    });

    it('shows organizations, invites, and settings for system_admin', () => {
        auth.setUser({ id: '1', role: 'system_admin', organization_id: null });
        expect(manageSections().map((s) => s.id)).toEqual(['organizations', 'invites', 'settings']);
    });

    it('shows users and settings for org_admin', () => {
        auth.setUser({ id: '2', role: 'org_admin', organization_id: 'org-1' });
        expect(manageSections().map((s) => s.id)).toEqual(['users', 'settings']);
    });

    it('shows only settings for regular user', () => {
        auth.setUser({ id: '3', role: 'user', organization_id: 'org-1' });
        expect(manageSections().map((s) => s.id)).toEqual(['settings']);
    });
});
