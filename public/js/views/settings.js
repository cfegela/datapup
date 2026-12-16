import { api } from '../api.js';
import { auth } from '../auth.js';
import { router } from '../router.js';
import { escapeHtml } from '../utils/formatting.js';
import { roleBadgeClass, roleLabel } from '../utils/helpers.js';

export async function forcePasswordChangeView() {
    const container = document.getElementById('view-container');

    container.innerHTML = `
        <div class="login-container">
            <div class="login-card card">
                <div class="login-header">
                    <h1 class="login-title">Change Password Required</h1>
                    <p class="login-subtitle">You must change your password before continuing</p>
                </div>
                <form id="force-password-form">
                    <div class="form-group">
                        <label class="form-label" for="current_password">Current Password *</label>
                        <input type="password" id="current_password" class="form-input" required autocomplete="current-password">
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="new_password">New Password *</label>
                        <input type="password" id="new_password" class="form-input" required minlength="8" autocomplete="new-password">
                        <small style="color: var(--text-secondary);">Minimum 8 characters with upper, lower, digit, and symbol</small>
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="confirm_password">Confirm New Password *</label>
                        <input type="password" id="confirm_password" class="form-input" required minlength="8" autocomplete="new-password">
                    </div>
                    <div id="error-message" class="form-error" style="display: none;"></div>
                    <button type="submit" class="btn btn-primary" style="width: 100%;">Change Password</button>
                </form>
            </div>
        </div>
    `;

    const form = container.querySelector('#force-password-form');
    const errorMessage = container.querySelector('#error-message');

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        errorMessage.style.display = 'none';

        const currentPassword = form.current_password.value;
        const newPassword = form.new_password.value;
        const confirmPassword = form.confirm_password.value;

        if (newPassword !== confirmPassword) {
            errorMessage.textContent = 'New passwords do not match';
            errorMessage.style.display = 'block';
            return;
        }

        const submitBtn = form.querySelector('button[type="submit"]');
        submitBtn.disabled = true;
        submitBtn.textContent = 'Changing...';

        try {
            await api.changePassword(currentPassword, newPassword);
            const userData = await api.getMe();
            auth.setUser(userData);
            auth.notify();
            router.navigate(auth.homePath());
        } catch (error) {
            errorMessage.textContent = error.message || 'Failed to change password';
            errorMessage.style.display = 'block';
            submitBtn.disabled = false;
            submitBtn.textContent = 'Change Password';
        }
    });
}

export async function settingsView(params, target) {
    const container = target || document.getElementById('view-container');
    const user = auth.getUser();

    container.innerHTML = `
        <div>
            <div class="page-header">
                <h2 class="page-title">Settings</h2>
            </div>

            <div class="card">
                <h2 class="card-header">Account Information</h2>
                <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1.5rem;">
                    <div>
                        <label class="form-label">Full Name</label>
                        <p style="margin-top: 0.25rem; font-weight: 500;">${escapeHtml(user.first_name)} ${escapeHtml(user.last_name)}</p>
                    </div>
                    <div>
                        <label class="form-label">Email Address</label>
                        <p style="margin-top: 0.25rem;">${escapeHtml(user.email)}</p>
                    </div>
                    <div>
                        <label class="form-label">Role</label>
                        <div style="margin-top: 0.25rem;">
                            <span class="badge ${roleBadgeClass(user.role)}">${escapeHtml(roleLabel(user.role))}</span>
                        </div>
                    </div>
                </div>
            </div>

            <div class="card">
                <h2 class="card-header">Security</h2>
                <p style="color: var(--text-secondary); margin-bottom: 1.25rem; font-size: 0.875rem;">
                    Change your password. Signing in from other devices will be revoked automatically.
                </p>
                <form id="change-password-form">
                    <div class="form-group">
                        <label class="form-label" for="current_password">Current Password *</label>
                        <input type="password" id="current_password" class="form-input" required autocomplete="current-password">
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="new_password">New Password *</label>
                        <input type="password" id="new_password" class="form-input" required minlength="8" autocomplete="new-password">
                        <small style="color: var(--text-secondary);">Minimum 8 characters with uppercase, lowercase, digit, and special character</small>
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="confirm_password">Confirm New Password *</label>
                        <input type="password" id="confirm_password" class="form-input" required minlength="8" autocomplete="new-password">
                    </div>
                    <div id="error-message" class="form-error" style="display: none;"></div>
                    <div id="success-message" class="form-success" style="display: none;">Password changed successfully</div>
                    <button type="submit" class="btn btn-primary">Change Password</button>
                </form>
            </div>
        </div>
    `;

    const form = container.querySelector('#change-password-form');
    const errorMessage = container.querySelector('#error-message');
    const successMessage = container.querySelector('#success-message');

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        errorMessage.style.display = 'none';
        successMessage.style.display = 'none';

        if (form.new_password.value !== form.confirm_password.value) {
            errorMessage.textContent = 'New passwords do not match';
            errorMessage.style.display = 'block';
            return;
        }

        const submitBtn = form.querySelector('button[type="submit"]');
        submitBtn.disabled = true;
        submitBtn.textContent = 'Changing...';

        try {
            await api.changePassword(form.current_password.value, form.new_password.value);
            successMessage.style.display = 'block';
            form.reset();
        } catch (error) {
            errorMessage.textContent = error.message || 'Failed to change password';
            errorMessage.style.display = 'block';
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = 'Change Password';
        }
    });
}
