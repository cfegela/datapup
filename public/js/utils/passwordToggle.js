const EYE_OPEN_SVG = `
<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path>
    <circle cx="12" cy="12" r="3"></circle>
</svg>`;

const EYE_OFF_SVG = `
<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"></path>
    <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"></path>
    <line x1="1" y1="1" x2="23" y2="23"></line>
    <path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"></path>
</svg>`;

/**
 * Wraps any un-enhanced <input type="password"> inside `root` with a show/hide
 * eye toggle button (CSP-safe, no inline handlers).
 */
export function enhancePasswordInputs(root = document) {
    const inputs = root.querySelectorAll('input[type="password"]');
    inputs.forEach((input) => {
        if (input.dataset.passwordToggleReady === '1') return;
        input.dataset.passwordToggleReady = '1';

        const wrapper = document.createElement('div');
        wrapper.className = 'password-field';

        const parent = input.parentNode;
        if (!parent) return;
        parent.insertBefore(wrapper, input);
        wrapper.appendChild(input);

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'password-toggle';
        btn.setAttribute('aria-label', 'Show password');
        btn.setAttribute('aria-pressed', 'false');
        btn.innerHTML = EYE_OPEN_SVG;

        btn.addEventListener('click', () => {
            const showing = input.type === 'text';
            input.type = showing ? 'password' : 'text';
            btn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
            btn.setAttribute('aria-pressed', showing ? 'false' : 'true');
            btn.innerHTML = showing ? EYE_OPEN_SVG : EYE_OFF_SVG;
        });

        wrapper.appendChild(btn);
    });
}

/**
 * Observes DOM updates (route transitions and modals) so every password field
 * across the application gets the show/hide eye toggle automatically.
 */
export function initPasswordToggles() {
    enhancePasswordInputs(document);
    if (typeof MutationObserver === 'undefined') return null;

    const observer = new MutationObserver((mutations) => {
        for (const m of mutations) {
            if (m.addedNodes.length > 0) {
                enhancePasswordInputs(document);
                break;
            }
        }
    });
    observer.observe(document.body, { childList: true, subtree: true });
    return observer;
}
