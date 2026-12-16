import { auth } from '../auth.js';
import { router } from '../router.js';
import { escapeHtml } from '../utils/formatting.js';

export async function registerView() {
    const container = document.getElementById('view-container');
    const prefillCode = new URLSearchParams(window.location.search).get('code') || '';

    container.innerHTML = `
        <div class="login-container">
            <div class="login-card card">
                <div class="login-header">
                    <img src="/images/datapup-logo.jpeg" alt="datapup.io" class="login-logo">
                    <p class="login-subtitle">Create your organization</p>
                </div>
                <form id="register-form">
                    <div class="form-group">
                        <label class="form-label" for="invite_code">Invite Code</label>
                        <input type="text" id="invite_code" class="form-input" required
                            autocomplete="off" spellcheck="false" placeholder="XXXXX-XXXXX-XXXXX-XXXXX"
                            value="${escapeHtml(prefillCode)}">
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="organization_name">Organization Name</label>
                        <input type="text" id="organization_name" class="form-input" required maxlength="100"
                            placeholder="e.g., Acme Engineering">
                    </div>
                    <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 1rem;">
                        <div class="form-group">
                            <label class="form-label" for="first_name">First Name</label>
                            <input type="text" id="first_name" class="form-input" required autocomplete="given-name">
                        </div>
                        <div class="form-group">
                            <label class="form-label" for="last_name">Last Name</label>
                            <input type="text" id="last_name" class="form-input" required autocomplete="family-name">
                        </div>
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="email">Email</label>
                        <input type="email" id="email" class="form-input" required autocomplete="email"
                            placeholder="you@example.com">
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="password">Password</label>
                        <input type="password" id="password" class="form-input" required minlength="8"
                            autocomplete="new-password">
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="confirm_password">Confirm Password</label>
                        <input type="password" id="confirm_password" class="form-input" required minlength="8"
                            autocomplete="new-password">
                    </div>
                    <div id="error-message" class="form-error" style="display: none;"></div>
                    <button type="submit" class="btn btn-primary" style="width: 100%;">
                        Create Organization
                    </button>
                    <p style="text-align: center; margin-top: 1rem; font-size: 0.875rem; color: var(--text-secondary);">
                        Already have an account? <a href="/login" style="color: var(--primary);">Sign in</a>
                    </p>
                </form>
            </div>
        </div>
    `;

    const form = container.querySelector('#register-form');
    const errorMessage = container.querySelector('#error-message');
    const showError = (text) => {
        errorMessage.textContent = text;
        errorMessage.style.display = 'block';
    };

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        errorMessage.style.display = 'none';

        if (form.password.value !== form.confirm_password.value) {
            showError('Passwords do not match');
            return;
        }

        const submitBtn = form.querySelector('button[type="submit"]');
        submitBtn.disabled = true;
        submitBtn.textContent = 'Creating...';

        try {
            await auth.register({
                invite_code: form.invite_code.value.trim(),
                organization_name: form.organization_name.value.trim(),
                first_name: form.first_name.value.trim(),
                last_name: form.last_name.value.trim(),
                email: form.email.value.trim(),
                password: form.password.value,
            });
            router.navigate('/applications');
        } catch (error) {
            showError(error.message || 'Registration failed. Please try again.');
            submitBtn.disabled = false;
            submitBtn.textContent = 'Create Organization';
        }
    });
}
