import { auth } from './auth.js';
import { router } from './router.js';
import { initNavbar } from './components/navbar.js';
import { openModal } from './components/modal.js';
import { initPasswordToggles } from './utils/passwordToggle.js';
import { loginView } from './views/login.js';
import { registerView } from './views/register.js';
import { manageView } from './views/manage.js';
import { applicationsListView } from './views/applications.js';
import { applicationDashboardView } from './views/dashboard.js';
import { accountsListView, accountFormView } from './views/accounts.js';
import { alertsView, alertRuleFormView, webhookFormView } from './views/alerts.js';
import { userDetailView, userFormView } from './views/users.js';
import { organizationDetailView, organizationFormView } from './views/organizations.js';
import { forcePasswordChangeView } from './views/settings.js';

async function initApp() {
    initNavbar();
    initPasswordToggles();

    const ORG = { requireAuth: true, requireOrganization: true };
    const ORG_ADMIN = { requireAuth: true, roles: ['org_admin'] };
    const SYSTEM = { requireAuth: true, roles: ['system_admin'] };

    const id = (params) => encodeURIComponent(params[0]);
    const MODALS = [
        { path: '/accounts/new', title: 'Link Cloudflare Account', render: (p, m) => accountFormView(['new'], m), page: () => '/accounts', options: ORG_ADMIN },
        { path: '/accounts/:id/edit', title: 'Edit Cloudflare Account', render: (p, m) => accountFormView([p[0], 'edit'], m), page: () => '/accounts', options: ORG_ADMIN },
        { path: '/alerts/rules/:id/edit', title: 'Edit Alert Rule', render: (p, m) => alertRuleFormView([p[0]], m), page: () => '/alerts', options: ORG_ADMIN },
        { path: '/webhooks/new', title: 'Add Outbound Webhook', render: (p, m) => webhookFormView(['new'], m), page: () => '/alerts', options: ORG_ADMIN },
        { path: '/webhooks/:id/edit', title: 'Edit Outbound Webhook', render: (p, m) => webhookFormView([p[0], 'edit'], m), page: () => '/alerts', options: ORG_ADMIN },
        { path: '/admin/users/new', title: 'Add Member', render: (p, m) => userFormView(['admin', 'new'], m), page: () => '/manage#users', options: ORG_ADMIN },
        { path: '/admin/users/:id/edit', title: 'Edit Member', render: (p, m) => userFormView(['admin', p[0], 'edit'], m), page: (p) => `/admin/users/${id(p)}`, options: ORG_ADMIN },
        { path: '/admin/organizations/new', title: 'Create Organization', render: (p, m) => organizationFormView(['admin', 'new'], m), page: () => '/manage#organizations', options: SYSTEM },
        { path: '/admin/organizations/:id/edit', title: 'Edit Organization', render: (p, m) => organizationFormView(['admin', p[0], 'edit'], m), page: (p) => `/admin/organizations/${id(p)}`, options: SYSTEM },
    ];

    for (const entry of MODALS) {
        const open = (params) => openModal(entry.title, (modal) => entry.render(params, modal));
        router.addModalRoute(entry.path, open);
        router.addRoute(entry.path, async (params) => {
            await router.redirect(entry.page(params));
            open(params);
        }, entry.options);
    }

    router.addRoute('/login', loginView, { guestOnly: true });
    router.addRoute('/register', registerView, { guestOnly: true });
    router.addRoute('/force-password-change', forcePasswordChangeView, { requireAuth: true, allowPasswordChange: true });
    router.addRoute('/', () => router.redirect(auth.homePath()), { requireAuth: true });

    router.addRoute('/applications', applicationsListView, ORG);
    router.addRoute('/applications/:id', applicationDashboardView, ORG);
    router.addRoute('/accounts', accountsListView, ORG);
    router.addRoute('/alerts', alertsView, ORG);

    router.addRoute('/manage', manageView, { requireAuth: true });
    router.addRoute('/settings', () => router.redirect('/manage#settings'), { requireAuth: true });
    router.addRoute('/admin/users', () => router.redirect('/manage#users'), ORG_ADMIN);
    router.addRoute('/admin/users/:id', (params) => userDetailView(['admin', params[0]]), ORG_ADMIN);
    router.addRoute('/admin/organizations', () => router.redirect('/manage#organizations'), SYSTEM);
    router.addRoute('/admin/organizations/:id', (params) => organizationDetailView(['admin', params[0]]), SYSTEM);
    router.addRoute('/admin/invites', () => router.redirect('/manage#invites'), SYSTEM);

    await auth.init();

    const publicPaths = ['/login', '/register'];
    if (!auth.isAuthenticated() && !publicPaths.includes(window.location.pathname)) {
        router.navigate('/login');
    } else {
        router.navigate();
    }
}

initApp();
