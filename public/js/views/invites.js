import { api } from '../api.js';
import { escapeHtml, formatDate } from '../utils/formatting.js';

const STATUS_BADGE = {
    active: 'badge-success',
    redeemed: 'badge-primary',
    expired: 'badge-closed',
    revoked: 'badge-danger',
};

export async function invitesView(params, target) {
    const container = target || document.getElementById('view-container');

    container.innerHTML = `
        <div>
            <div class="page-header">
                <h2 class="page-title">Organization Invites</h2>
            </div>

            <div class="card">
                <h2 class="card-header">Issue Invite</h2>
                <p style="color: var(--text-secondary); margin-bottom: 1rem; font-size: 0.875rem;">
                    Each code can be used once to create a new organization. The person who redeems it becomes that organization's Org Admin.
                </p>
                <form id="invite-form" style="display: grid; grid-template-columns: 2fr 1fr auto; gap: 1rem; align-items: end;">
                    <div class="form-group" style="margin-bottom: 0;">
                        <label class="form-label" for="note">Note (who is it for?)</label>
                        <input type="text" id="note" class="form-input" maxlength="200" placeholder="e.g., Acme Corp trial">
                    </div>
                    <div class="form-group" style="margin-bottom: 0;">
                        <label class="form-label" for="expires_in_days">Expires in (days)</label>
                        <input type="number" id="expires_in_days" class="form-input" min="1" max="90" value="14" required>
                    </div>
                    <button type="submit" class="btn btn-primary">Generate Code</button>
                </form>
                <div id="new-invite" style="display: none; margin-top: 1.25rem;"></div>
            </div>

            <div id="invites-container">
                <div class="loading">Loading invites...</div>
            </div>
        </div>
    `;

    const form = container.querySelector('#invite-form');
    const newInvite = container.querySelector('#new-invite');

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const submitBtn = form.querySelector('button[type="submit"]');
        submitBtn.disabled = true;
        try {
            const invite = await api.createInvite({
                note: form.note.value.trim(),
                expires_in_days: Number(form.expires_in_days.value),
            });
            const link = `${window.location.origin}/register?code=${encodeURIComponent(invite.code)}`;
            newInvite.innerHTML = `
                <label class="form-label">New invite code (copy now — shown once):</label>
                <div style="display: flex; gap: 0.5rem; align-items: center; flex-wrap: wrap; margin-top: 0.25rem;">
                    <code class="code-snippet" style="font-size: 1rem;">${escapeHtml(invite.code)}</code>
                    <button type="button" class="btn btn-secondary btn-sm" data-copy="${escapeHtml(invite.code)}">Copy code</button>
                    <button type="button" class="btn btn-secondary btn-sm" data-copy="${escapeHtml(link)}">Copy sign-up link</button>
                </div>
            `;
            newInvite.style.display = 'block';
            newInvite.querySelectorAll('[data-copy]').forEach(btn => {
                btn.addEventListener('click', async () => {
                    try {
                        await navigator.clipboard.writeText(btn.dataset.copy);
                        btn.textContent = 'Copied!';
                    } catch {
                        btn.textContent = 'Copy failed';
                    }
                });
            });
            form.note.value = '';
            await loadInvites(container);
        } catch (error) {
            alert('Failed to create invite: ' + error.message);
        } finally {
            submitBtn.disabled = false;
        }
    });

    await loadInvites(container);
}

async function loadInvites(container) {
    const listContainer = container.querySelector('#invites-container');
    try {
        const invites = await api.getInvites();

        if (invites.length === 0) {
            listContainer.innerHTML = `
                <div class="empty-state">
                    <div class="empty-state-icon">✉️</div>
                    <h2>No invites yet</h2>
                    <p>Generate a code above to invite a new organization.</p>
                </div>
            `;
            return;
        }

        listContainer.innerHTML = `
            <div class="card">
                <div class="table-container">
                    <table>
                        <thead>
                            <tr>
                                <th>Note</th>
                                <th>Status</th>
                                <th>Organization</th>
                                <th>Created</th>
                                <th>Expires</th>
                                <th>Actions</th>
                            </tr>
                        </thead>
                        <tbody>
                            ${invites.map(invite => `
                                <tr>
                                    <td data-label="Note">${invite.note ? escapeHtml(invite.note) : '-'}</td>
                                    <td data-label="Status"><span class="badge ${STATUS_BADGE[invite.status] || ''}">${escapeHtml(invite.status)}</span></td>
                                    <td data-label="Organization">${invite.organization_id
                                        ? `<a href="/admin/organizations/${invite.organization_id}" style="color: var(--primary);">${escapeHtml(invite.organization_name || 'Organization')}</a>${invite.redeemed_by_email ? `<br><small style="color: var(--text-secondary);">${escapeHtml(invite.redeemed_by_email)}</small>` : ''}`
                                        : '-'}</td>
                                    <td data-label="Created">${formatDate(invite.created_at)}</td>
                                    <td data-label="Expires">${formatDate(invite.expires_at)}</td>
                                    <td data-label="Actions">
                                        ${invite.status === 'active'
                                            ? `<button type="button" class="btn btn-danger btn-sm" data-revoke="${invite.id}">Revoke</button>`
                                            : ''}
                                    </td>
                                </tr>
                            `).join('')}
                        </tbody>
                    </table>
                </div>
            </div>
        `;

        listContainer.querySelectorAll('[data-revoke]').forEach(btn => {
            btn.addEventListener('click', async () => {
                if (!confirm('Revoke this invite code?')) return;
                try {
                    await api.revokeInvite(btn.dataset.revoke);
                    await loadInvites(container);
                } catch (error) {
                    alert('Failed to revoke invite: ' + error.message);
                }
            });
        });
    } catch (error) {
        listContainer.innerHTML = `<div class="card"><p style="color: var(--danger);">Failed to load invites: ${escapeHtml(error.message)}</p></div>`;
    }
}
