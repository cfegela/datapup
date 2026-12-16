import { api } from '../api.js';
import { router } from '../router.js';
import { escapeHtml } from '../utils/formatting.js';
import { roleBadgeClass, roleLabel, sortByLabel } from '../utils/helpers.js';

export async function usersListView(params, target) {
    const container = target || document.getElementById('view-container');

    container.innerHTML = `
        <div>
            <div class="page-header">
                <h2 class="page-title">Organization Members</h2>
                <a href="/admin/users/new" class="btn btn-primary">Add Member</a>
            </div>
            <div id="users-container">
                <div class="loading">Loading members...</div>
            </div>
        </div>
    `;

    try {
        const users = await api.getUsers();
        const usersContainer = container.querySelector('#users-container');

        if (users.length === 0) {
            usersContainer.innerHTML = `
                <div class="empty-state">
                    <div class="empty-state-icon">👥</div>
                    <h2>No members yet</h2>
                    <p>Add members to grant them access to dashboards and alerts.</p>
                </div>
            `;
            return;
        }

        usersContainer.innerHTML = `
            <div class="card">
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
                            ${users.map(user => `
                                <tr>
                                    <td data-label="Name"><strong>${escapeHtml(user.first_name)} ${escapeHtml(user.last_name)}</strong></td>
                                    <td data-label="Email">${escapeHtml(user.email)}</td>
                                    <td data-label="Role"><span class="badge ${roleBadgeClass(user.role)}">${escapeHtml(roleLabel(user.role))}</span></td>
                                    <td data-label="Status"><span class="badge ${user.is_active ? 'badge-success' : 'badge-danger'}">${user.is_active ? 'Active' : 'Inactive'}</span></td>
                                    <td data-label="Actions">
                                        <div class="actions">
                                            <a href="/admin/users/${user.id}" class="btn btn-secondary btn-sm">View</a>
                                            <a href="/admin/users/${user.id}/edit" class="btn btn-secondary btn-sm">Edit</a>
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
        container.querySelector('#users-container').innerHTML = `
            <div class="card"><p style="color: var(--danger);">Failed to load members: ${escapeHtml(error.message)}</p></div>
        `;
    }
}

export async function userDetailView(params) {
    const container = document.getElementById('view-container');
    const [, id] = params;
    if (!id) {
        router.navigate('/manage#users');
        return;
    }

    container.innerHTML = '<div class="loading">Loading member...</div>';

    try {
        const user = await api.getUser(id);
        container.innerHTML = `
            <div>
                <div class="page-header">
                    <h1 class="page-title">${escapeHtml(user.first_name)} ${escapeHtml(user.last_name)}</h1>
                    <div class="actions">
                        <a href="/manage#users" class="btn btn-secondary">Back</a>
                        <a href="/admin/users/${id}/edit" class="btn btn-primary">Edit</a>
                    </div>
                </div>

                <div class="card">
                    <h2 class="card-header">Member Information</h2>
                    <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1.5rem;">
                        <div>
                            <label class="form-label">Email Address</label>
                            <p>${escapeHtml(user.email)}</p>
                        </div>
                        <div>
                            <label class="form-label">Role</label>
                            <div><span class="badge ${roleBadgeClass(user.role)}">${escapeHtml(roleLabel(user.role))}</span></div>
                        </div>
                        <div>
                            <label class="form-label">Status</label>
                            <div><span class="badge ${user.is_active ? 'badge-success' : 'badge-danger'}">${user.is_active ? 'Active' : 'Inactive'}</span></div>
                        </div>
                    </div>
                </div>

                <div class="card">
                    <h2 class="card-header">Danger Zone</h2>
                    <p style="color: var(--text-secondary); margin-bottom: 1rem; font-size: 0.875rem;">
                        Remove this member's access to your organization. Their email can be reused later.
                    </p>
                    <button type="button" class="btn btn-danger" id="delete-user-btn">Delete Member</button>
                </div>
            </div>
        `;

        container.querySelector('#delete-user-btn').addEventListener('click', async () => {
            if (!confirm('Delete this member? They will lose access immediately.')) return;
            try {
                await api.deleteUser(id);
                router.navigate('/manage#users');
            } catch (error) {
                alert('Failed to delete member: ' + error.message);
            }
        });
    } catch (error) {
        container.innerHTML = `<div class="card"><p style="color: var(--danger);">Failed to load member: ${escapeHtml(error.message)}</p></div>`;
    }
}

export async function userFormView(params, modal) {
    const container = modal.body;
    const [, id, action] = params;
    const isEdit = action === 'edit';

    let user = null;
    if (isEdit && id) {
        container.innerHTML = '<div class="loading">Loading member...</div>';
        try {
            user = await api.getUser(id);
        } catch (error) {
            alert('Failed to load member: ' + error.message);
            modal.cancel();
            return;
        }
    }

    const roleOptions = sortByLabel(['user', 'org_admin'], roleLabel);
    const selectedRole = user ? user.role : 'user';

    container.innerHTML = `
        <form id="user-form">
            <div class="card">
                <h2 class="card-header">Member Details</h2>
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1rem;">
                    <div class="form-group">
                        <label class="form-label" for="first_name">First Name *</label>
                        <input type="text" id="first_name" class="form-input" required value="${user ? escapeHtml(user.first_name) : ''}">
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="last_name">Last Name *</label>
                        <input type="text" id="last_name" class="form-input" required value="${user ? escapeHtml(user.last_name) : ''}">
                    </div>
                </div>
                <div class="form-group" style="margin-bottom: 0;">
                    <label class="form-label" for="email">Email Address *</label>
                    <input type="email" id="email" class="form-input" required value="${user ? escapeHtml(user.email) : ''}">
                </div>
            </div>

            ${!isEdit ? `
            <div class="card">
                <h2 class="card-header">Initial Password</h2>
                <div class="form-group" style="margin-bottom: 0;">
                    <label class="form-label" for="password">Password *</label>
                    <input type="password" id="password" class="form-input" required minlength="8" placeholder="Upper, lower, digit, and special character">
                    <small style="color: var(--text-secondary);">They will be prompted to change it on first sign-in.</small>
                </div>
            </div>
            ` : ''}

            <div class="card">
                <h2 class="card-header">Access & Permissions</h2>
                <div class="form-group" ${!isEdit ? 'style="margin-bottom: 0;"' : ''}>
                    <label class="form-label" for="role">Role *</label>
                    <select id="role" class="form-select" required>
                        ${roleOptions.map(r => `<option value="${r}" ${selectedRole === r ? 'selected' : ''}>${roleLabel(r)}</option>`).join('')}
                    </select>
                    <small style="color: var(--text-secondary);">Org Admins manage Cloudflare accounts, alert rules, webhooks, and users. Members have read-only access to dashboards and alerts.</small>
                </div>
                ${isEdit ? `
                <div class="form-group" style="margin-bottom: 0;">
                    <label style="display: flex; align-items: center; gap: 0.5rem; cursor: pointer;">
                        <input type="checkbox" id="is_active" ${user && user.is_active ? 'checked' : ''}>
                        <span>Active</span>
                    </label>
                </div>
                ` : ''}
            </div>

            ${isEdit ? `
            <div class="card">
                <h2 class="card-header">Password Reset</h2>
                <div class="form-group" style="margin-bottom: 0;">
                    <label class="form-label" for="new_password">New Password (optional)</label>
                    <input type="password" id="new_password" class="form-input" minlength="8" placeholder="Leave blank to keep current password">
                </div>
            </div>
            ` : ''}

            <div class="card">
                <div style="display: flex; gap: 1rem;">
                    <button type="submit" class="btn btn-primary">${isEdit ? 'Update' : 'Add'} Member</button>
                    <button type="button" class="btn btn-secondary" data-action="close-modal">Cancel</button>
                </div>
            </div>
        </form>
    `;

    const form = container.querySelector('#user-form');
    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const data = {
            first_name: form.first_name.value.trim(),
            last_name: form.last_name.value.trim(),
            email: form.email.value.trim(),
            role: form.role.value,
        };
        if (isEdit) {
            data.is_active = form.is_active.checked;
            if (form.new_password.value) data.password = form.new_password.value;
        } else {
            data.password = form.password.value;
        }

        const btn = form.querySelector('button[type="submit"]');
        btn.disabled = true;
        try {
            if (isEdit) await api.updateUser(id, data);
            else await api.createUser(data);
            modal.done();
        } catch (error) {
            alert(`Failed to save member: ${error.message}`);
            btn.disabled = false;
        }
    });
}
