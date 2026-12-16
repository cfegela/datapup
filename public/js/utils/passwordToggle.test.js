import { describe, it, expect } from 'vitest';
import { enhancePasswordInputs } from './passwordToggle.js';

describe('passwordToggle', () => {
    it('adds an eye button that toggles password visibility and ARIA state', () => {
        document.body.innerHTML = `
            <form id="f">
                <input type="password" id="password" class="form-input" value="Secret!123">
            </form>
        `;
        enhancePasswordInputs(document);
        // Calling twice is idempotent
        enhancePasswordInputs(document);

        const input = document.getElementById('password');
        const buttons = document.querySelectorAll('.password-toggle');
        expect(buttons).toHaveLength(1);
        expect(input.type).toBe('password');
        expect(buttons[0].getAttribute('aria-pressed')).toBe('false');

        buttons[0].click();
        expect(input.type).toBe('text');
        expect(buttons[0].getAttribute('aria-pressed')).toBe('true');
        expect(buttons[0].getAttribute('aria-label')).toBe('Hide password');

        buttons[0].click();
        expect(input.type).toBe('password');
        expect(buttons[0].getAttribute('aria-pressed')).toBe('false');
    });
});
