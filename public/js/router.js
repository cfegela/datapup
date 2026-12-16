import { auth } from './auth.js';

class Router {
    constructor() {
        this.routes = [];
        this.modalRoutes = [];
        this.currentRoute = null;
        this.viewContainer = document.getElementById('view-container');

        window.addEventListener('popstate', () => this.navigate());

        document.addEventListener('click', (e) => {
            if (e.target.closest('[data-action="back"]')) {
                e.preventDefault();
                history.back();
            }
        });

        document.addEventListener('click', (e) => {
            if (e.target.matches('a[href^="/"]') || e.target.closest('a[href^="/"]')) {
                const link = e.target.matches('a') ? e.target : e.target.closest('a');
                e.preventDefault();
                const href = link.getAttribute('href');
                const modal = this.matchRoute(href, this.modalRoutes);
                if (modal) {
                    modal.route.handler(modal.params);
                    return;
                }
                this.navigate(href);
            }
        });
    }

    addRoute(path, handler, options = {}) {
        this.routes.push({ path, handler, options });
    }

    addModalRoute(path, handler) {
        this.modalRoutes.push({ path, handler, options: {} });
    }

    matchRoute(urlPath, routes = this.routes) {
        const cleanPath = urlPath.split('?')[0].split('#')[0];
        for (const route of routes) {
            const routeParts = route.path.split('/').filter(Boolean);
            const urlParts = cleanPath.split('/').filter(Boolean);

            if (routeParts.length !== urlParts.length) continue;

            const params = [];
            let isMatch = true;
            for (let i = 0; i < routeParts.length; i++) {
                if (routeParts[i].startsWith(':')) {
                    params.push(decodeURIComponent(urlParts[i]));
                } else if (routeParts[i] !== urlParts[i]) {
                    isMatch = false;
                    break;
                }
            }
            if (isMatch) return { route, params };
        }
        return null;
    }

    async navigate(path) {
        if (path) {
            window.history.pushState(null, '', path);
            await this.navigate();
            return;
        }

        const pathname = window.location.pathname || '/';
        const match = this.matchRoute(pathname);

        if (!match) {
            this.viewContainer.innerHTML = '<div class="empty-state"><h2>Page not found</h2></div>';
            return;
        }

        const { route, params } = match;

        if (route.options.requireAuth && !auth.isAuthenticated()) {
            this.navigate('/login');
            return;
        }

        if (route.options.requireAuth && auth.isAuthenticated() && !route.options.allowPasswordChange) {
            const user = auth.getUser();
            if (user && user.must_change_password) {
                this.navigate('/force-password-change');
                return;
            }
        }

        if (route.options.roles && !route.options.roles.includes(auth.getUser()?.role)) {
            this.redirect(auth.homePath());
            return;
        }

        if (route.options.requireOrganization && !auth.hasOrganization()) {
            this.redirect(auth.homePath());
            return;
        }

        if (route.options.guestOnly && auth.isAuthenticated()) {
            this.redirect(auth.homePath());
            return;
        }

        this.currentRoute = route;
        await route.handler(params);
        window.dispatchEvent(new CustomEvent('routechange'));
    }

    async redirect(path) {
        window.history.replaceState(null, '', path);
        await this.navigate();
    }
}

export const router = new Router();
