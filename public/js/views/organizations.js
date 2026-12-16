import { api } from '../api.js';
import { router } from '../router.js';
import { escapeHtml } from '../utils/formatting.js';
import { roleBadgeClass, roleLabel } from '../utils/helpers.js';

export async function organizationsListView(params, target) {
    const container = target || document.getElementById('view-container');

    container.innerHTML = `
        <div>
            <div class="page-header">
                <h2 class="page-title">Organizations</h2>
                <a href="/admin/organizations/new" class="btn btn-primary">Create Organization</a>
            </div>
            <div id="organizations-container">
                <div class="loading">Loading organizations...</div>
            </div>
        </div>
    `;

    try {
        const orgs = await api.getOrganizations();
        const orgsContainer = container.querySelector('#organizations-container');

        if (orgs.length === 0) {
            orgsContainer.innerHTML = `
                <div class="empty-state">
                    <div class="empty-state-icon">🏢</div>
                    <h2>No organizations yet</h2>
                    <p>Create an organization or issue an invite code below.</p>
                </div>
            `;
            return;
        }

        orgsContainer.innerHTML = `
            <div class="card">
                <div class="table-container">
                    <table>
                        <thead>
                            <tr>
                                <th>Name</th>
                                <th>Members</th>
                                <th>CF Accounts</th>
                                <th>Apps</th>
                                <th>Description</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${orgs.map(org => `
                                <tr>
                                    <td data-label="Name"><strong>${escapeHtml(org.name)}</strong></td>
                                    <td data-label="Members">${org.user_count ?? 0}</td>
                                    <td data-label="CF Accounts">${org.account_count ?? 0}</td>
                                    <td data-label="Apps">${org.app_count ?? 0}</td>
                                    <td data-label="Description">${org.description ? escapeHtml(org.description.substring(0, 80)) : '-'}</td>
                                    <td data-label="Actions">
                                        <div class="actions">
                                            <a href="/admin/organizations/${org.id}" class="btn btn-secondary btn-sm">View</a>
                                            <a href="/admin/organizations/${org.id}/edit" class="btn btn-secondary btn-sm">Edit</a>
                                        </div>
                                    </td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        `;
    } catch (error) {
        container.querySelector('#organizations-container').innerHTML = `
            <div class="card"><p style="color: var(--danger);">Failed to load organizations: ${escapeHtml(error.message)}</p></div>
        `;
    }
}

let pendingNotice = null;

export async function organizationDetailView(params) {
    const container = document.getElementById('view-container');
    const [, id] = params;
    if (!id) {
        router.navigate('/manage#organizations');
        return;
    }

    container.innerHTML = '<div class="loading">Loading organization...</div>';

    try {
        const [org, members] = await Promise.all([
            api.getOrganization(id),
            api.getOrganizationMembers(id),
        ]);

        container.innerHTML = `
            <div>
                <div class="page-header">
                    <div>
                        <h1 class="page-title">${escapeHtml(org.name)}</h1>
                        <p class="page-subtitle">${org.account_count ?? 0} Cloudflare account(s) &middot; ${org.app_count ?? 0} active app(s)</p>
                    </div>
                    <div class="actions">
                        <a href="/manage#organizations" class="btn btn-secondary">Back</a>
                        <a href="/admin/organizations/${id}/edit" class="btn btn-primary">Edit</a>
                    </div>
                </div>

                <div class="card">
                    <h2 class="card-header">Organization Information</h2>
                    <p style="white-space: pre-wrap;">${org.description ? escapeHtml(org.description) : '<span style="color: var(--text-secondary); font-style: italic;">No description provided</span>'}</p>
                </div>

                <div id="support-notice"></div>

                <div class="card">
                    <h2 class="card-header">Members (${members.length})</h2>
                    <p style="color: var(--text-secondary); margin-bottom: 1rem; font-size: 0.875rem;">
                        Support actions only. Organization admins manage their own users and Cloudflare accounts.
                    </p>
                    ${members.length === 0 ? `
                        <div class="empty-state"><p>No members yet. Add an Org Admin below.</p></div>
                    ` : `
                        <div class="table-container">
                            <table>
                                <thead>
                                    <tr>
                                        <th>Name</th>
                                        <th>Email</th>
                                        <th>Role</th>
                                        <th>Status</th>
                                        <th>Actions</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    ${members.map(user => `
                                        <tr>
                                            <td data-label="Name"><strong>${escapeHtml(user.first_name)} ${escapeHtml(user.last_name)}</strong></td>
                                            <td data-label="Email">${escapeHtml(user.email)}</td>
                                            <td data-label="Role"><span class="badge ${roleBadgeClass(user.role)}">${escapeHtml(roleLabel(user.role))}</span></td>
                                            <td data-label="Status"><span class="badge ${user.is_active ? 'badge-success' : 'badge-danger'}">${user.is_active ? 'Active' : 'Inactive'}</span></td>
                                            <td data-label="Actions">
                                                <div class="actions">
                                                    <button type="button" class="btn btn-secondary btn-sm" data-support="reset" data-user-id="${escapeHtml(user.id)}" data-name="${escapeHtml(user.first_name)} ${escapeHtml(user.last_name)}">Reset password</button>
                                                    <button type="button" class="btn ${user.is_active ? 'btn-danger' : 'btn-primary'} btn-sm" data-support="${user.is_active ? 'deactivate' : 'reactivate'}" data-user-id="${escapeHtml(user.id)}" data-name="${escapeHtml(user.first_name)} ${escapeHtml(user.last_name)}">${user.is_active ? 'Deactivate' : 'Reactivate'}</button>
                                                </div>
                                            </td>
                                        </tr>
                                    `).join('')}
                                </tbody>
                            </table>
                        </div>
                    `}
                </div>

                <div class="card">
                    <h2 class="card-header">Add Org Admin</h2>
                    <p style="color: var(--text-secondary); margin-bottom: 1rem; font-size: 0.875rem;">
                        A one-time temporary password will be generated and required to change at first sign-in.
                    </p>
                    <form id="add-admin-form" style="display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1rem; align-items: end;">
                        <div class="form-group" style="margin-bottom: 0;">
                            <label class="form-label" for="admin_first_name">First Name</label>
                            <input type="text" id="admin_first_name" class="form-input" required>
                        </div>
                        <div class="form-group" style="margin-bottom: 0;">
                            <label class="form-label" for="admin_last_name">Last Name</label>
                            <input type="text" id="admin_last_name" class="form-input" required>
                        </div>
                        <div class="form-group" style="margin-bottom: 0;">
                            <label class="form-label" for="admin_email">Email</label>
                            <input type="email" id="admin_email" class="form-input" required>
                        </div>
                        <button type="submit" class="btn btn-primary">Add Org Admin</button>
                    </form>
                </div>

                <div class="card">
                    <h2 class="card-header">Danger Zone</h2>
                    <p style="color: var(--text-secondary); margin-bottom: 1rem; font-size: 0.875rem;">
                        Permanently delete this organization, its members, linked Cloudflare accounts, metrics, and alert rules.
                    </p>
                    <button type="button" class="btn btn-danger" id="delete-org-btn">Delete Organization</button>
                </div>
            </div>
        `;

        const notice = container.querySelector('#support-notice');
        const showTemporaryPassword = (who, password) => {
            notice.innerHTML = `
                <div class="card" style="border: 1px solid var(--warning);">
                    <h2 class="card-header">Temporary password for ${escapeHtml(who)}</h2>
                    <p style="color: var(--text-secondary); margin-bottom: 0.75rem; font-size: 0.875rem;">
                        Copy it now and share it securely; it won't be shown again.
                    </p>
                    <div style="display: flex; gap: 0.5rem; align-items: center; flex-wrap: wrap;">
                        <code class="code-snippet" style="font-size: 1rem;">${escapeHtml(password)}</code>
                        <button type="button" class="btn btn-secondary btn-sm" id="copy-temp-password">Copy</button>
                    </div>
                </div>
            `;
            notice.querySelector('#copy-temp-password').addEventListener('click', async (e) => {
                try {
                    await navigator.clipboard.writeText(password);
                    e.target.textContent = 'Copied!';
                } catch {
                    e.target.textContent = 'Copy failed';
                }
            });
        };

        if (pendingNotice) {
            const { who, password } = pendingNotice;
            pendingNotice = null;
            showTemporaryPassword(who, password);
        }

        container.querySelectorAll('[data-support]').forEach(btn => {
            btn.addEventListener('click', async () => {
                const { support, userId, name } = btn.dataset;
                try {
                    if (support === 'reset') {
                        if (!confirm(`Reset ${name}'s password?`)) return;
                        const result = await api.resetOrganizationMemberPassword(id, userId);
                        showTemporaryPassword(name, result.temporary_password);
                    } else {
                        const activate = support === 'reactivate';
                        if (!activate && !confirm(`Deactivate ${name}?`)) return;
                        await api.setOrganizationMemberActive(id, userId, activate);
                        await organizationDetailView(params);
                    }
                } catch (error) {
                    alert(`Failed: ${error.message}`);
                }
            });
        });

        container.querySelector('#add-admin-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            const form = e.target;
            const btn = form.querySelector('button[type="submit"]');
            btn.disabled = true;
            try {
                const result = await api.addOrganizationAdmin(id, {
                    first_name: form.admin_first_name.value.trim(),
                    last_name: form.admin_last_name.value.trim(),
                    email: form.admin_email.value.trim(),
                });
                pendingNotice = {
                    who: `${result.user.first_name} ${result.user.last_name}`,
                    password: result.temporary_password,
                };
                await organizationDetailView(params);
            } catch (error) {
                alert(`Failed to add org admin: ${error.message}`);
                btn.disabled = false;
            }
        });

        container.querySelector('#delete-org-btn').addEventListener('click', async () => {
            if (!confirm(`Delete organization "${org.name}" and all its data? This cannot be undone.`)) return;
            try {
                await api.deleteOrganization(id);
                router.navigate('/manage#organizations');
            } catch (error) {
                alert('Failed to delete organization: ' + error.message);
            }
        });
    } catch (error) {
        container.innerHTML = `<div class="card"><p style="color: var(--danger);">Failed to load organization: ${escapeHtml(error.message)}</p></div>`;
    }
}

export async function organizationFormView(params, modal) {
    const container = modal.body;
    const [, id, action] = params;
    const isEdit = action === 'edit';

    let org = null;
    if (isEdit && id) {
        container.innerHTML = '<div class="loading">Loading organization...</div>';
        try {
            org = await api.getOrganization(id);
        } catch (error) {
            alert('Failed to load organization: ' + error.message);
            modal.cancel();
            return;
        }
    }

    container.innerHTML = `
        <form id="organization-form">
            <div class="card">
                <h2 class="card-header">Organization Information</h2>
                <div class="form-group">
                    <label class="form-label" for="name">Organization Name *</label>
                    <input type="text" id="name" class="form-input" required placeholder="e.g., Acme Engineering" value="${org ? escapeHtml(org.name) : ''}">
                </div>
                <div class="form-group" style="margin-bottom: 0;">
                    <label class="form-label" for="description">Description</label>
                    <textarea id="description" class="form-textarea" placeholder="Optional notes about this organization...">${org ? escapeHtml(org.description || '') : ''}</textarea>
                </div>
            </div>
            <div class="card">
                <div style="display: flex; gap: 1rem;">
                    <button type="submit" class="btn btn-primary">${isEdit ? 'Update' : 'Create'} Organization</button>
                    <button type="button" class="btn btn-secondary" data-action="close-modal">Cancel</button>
                </div>
            </div>
        </form>
    `;

    const form = container.querySelector('#organization-form');
    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const data = { name: form.name.value.trim(), description: form.description.value.trim() };
        const btn = form.querySelector('button[type="submit"]');
        btn.disabled = true;
        try {
            if (isEdit) await api.updateOrganization(id, data);
            else await api.createOrganization(data);
            modal.done();
        } catch (error) {
            alert('Failed to save organization: ' + error.message);
            btn.disabled = false;
        }
    });
}
