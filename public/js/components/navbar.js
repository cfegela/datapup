import { auth } from '../auth.js';
import { router } from '../router.js';

class Navbar {
    constructor() {
        this.container = document.getElementById('navbar');
        this.render();
        auth.subscribe(() => this.render());
        window.addEventListener('popstate', () => this.updateActiveLink());
        window.addEventListener('routechange', () => this.updateActiveLink());
    }

    async handleLogout(e) {
        e.preventDefault();
        try {
            await auth.logout();
            router.navigate('/login');
        } catch (error) {
            console.error('Logout failed:', error);
        }
    }

    render() {
        if (!auth.isAuthenticated()) {
            this.container.innerHTML = '';
            return;
        }

        const links = [
            ...(auth.hasOrganization() ? [
                ['/applications', 'Applications'],
                ['/accounts', 'Cloudflare Accounts'],
                ['/alerts', 'Alerts'],
            ] : []),
            ['/manage', 'Manage'],
        ];

        this.container.innerHTML = `
            <div class="navbar-overlay" id="navbar-overlay"></div>
            <div class="navbar">
                <a href="/" class="navbar-brand" aria-label="datapup.io">
                    <img src="/images/datapup-header-logo.jpeg" alt="datapup.io" class="navbar-logo">
                </a>
                <button class="navbar-toggle" id="navbar-toggle" aria-label="Toggle navigation">
                    <span></span>
                    <span></span>
                    <span></span>
                </button>
                <div class="navbar-menu" id="navbar-menu">
                    ${links.map(([href, label]) => `<a href="${href}" class="navbar-link">${label}</a>`).join('')}
                    <button class="btn btn-secondary btn-sm" id="logout-btn">Logout</button>
                </div>
            </div>
        `;

        const navbarToggle = this.container.querySelector('#navbar-toggle');
        const navbarMenu = this.container.querySelector('#navbar-menu');
        const navbarOverlay = this.container.querySelector('#navbar-overlay');

        if (navbarToggle && navbarMenu && navbarOverlay) {
            const closeMenu = () => {
                navbarMenu.classList.remove('active');
                navbarToggle.classList.remove('active');
                navbarOverlay.classList.remove('active');
            };
            navbarToggle.addEventListener('click', () => {
                navbarMenu.classList.toggle('active');
                navbarToggle.classList.toggle('active');
                navbarOverlay.classList.toggle('active');
            });
            navbarOverlay.addEventListener('click', closeMenu);
            navbarMenu.querySelectorAll('.navbar-link').forEach((link) => {
                link.addEventListener('click', closeMenu);
            });
            const logoutBtn = this.container.querySelector('#logout-btn');
            if (logoutBtn) {
                logoutBtn.addEventListener('click', (e) => {
                    closeMenu();
                    this.handleLogout(e);
                });
            }
        }

        this.updateActiveLink();
    }

    updateActiveLink() {
        const pathname = window.location.pathname || '/';
        const links = this.container.querySelectorAll('.navbar-link');
        links.forEach((link) => {
            const href = link.getAttribute('href');
            const isActive = href === '/'
                ? pathname === '/'
                : pathname.startsWith(href) || (href === '/manage' && pathname.startsWith('/admin'));
            link.classList.toggle('active', isActive);
        });
    }
}

export function initNavbar() {
    return new Navbar();
}
