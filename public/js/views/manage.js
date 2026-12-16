import { auth } from '../auth.js';
import { invitesView } from './invites.js';
import { organizationsListView } from './organizations.js';
import { settingsView } from './settings.js';
import { usersListView } from './users.js';

export function manageSections() {
    if (auth.isSystemAdmin()) {
        return [
            { id: 'organizations', render: organizationsListView },
            { id: 'invites', render: invitesView },
            { id: 'settings', render: settingsView },
        ];
    }
    if (auth.isOrgAdmin()) {
        return [
            { id: 'users', render: usersListView },
            { id: 'settings', render: settingsView },
        ];
    }
    return [{ id: 'settings', render: settingsView }];
}

export async function manageView() {
    const container = document.getElementById('view-container');
    const sections = manageSections();

    container.innerHTML = `
        <div class="manage-page">
            <div class="page-header">
                <h1 class="page-title">Manage</h1>
            </div>
            ${sections.map(({ id }) => `<section id="${id}" class="manage-section"></section>`).join('')}
        </div>
    `;

    await Promise.all(
        sections.map(({ id, render }) => render([], container.querySelector(`#${id}`)))
    );

    const hash = window.location.hash.slice(1);
    const target = hash && container.querySelector(`#${CSS.escape(hash)}`);
    if (target) {
        target.scrollIntoView();
    } else {
        window.scrollTo(0, 0);
    }
}
