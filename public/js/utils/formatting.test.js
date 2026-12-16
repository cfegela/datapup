import { describe, it, expect } from 'vitest';
import { escapeHtml, formatBytes, formatCompactNumber, formatMs } from './formatting.js';

describe('formatting utilities', () => {
    it('escapes HTML special characters including quotes', () => {
        expect(escapeHtml(`<script>"a"&'b'</script>`)).toBe(
            '&lt;script&gt;&quot;a&quot;&amp;&#39;b&#39;&lt;/script&gt;'
        );
        expect(escapeHtml(null)).toBe('');
    });

    it('formats byte sizes cleanly', () => {
        expect(formatBytes(0)).toBe('0 B');
        expect(formatBytes(1024)).toBe('1.00 KiB');
        expect(formatBytes(1024 * 1024 * 5)).toBe('5.00 MiB');
        expect(formatBytes(null)).toBe('-');
    });

    it('formats compact numbers and milliseconds', () => {
        expect(formatCompactNumber(1500)).toBe('1.5K');
        expect(formatCompactNumber(2_500_000)).toBe('2.50M');
        expect(formatMs(12.34)).toBe('12.3 ms');
        expect(formatMs(1500)).toBe('1.50 s');
    });
});
