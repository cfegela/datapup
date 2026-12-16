import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, relative } from 'node:path';

const PUBLIC = join(import.meta.dirname, '..');

function sourceFiles(dir) {
    return readdirSync(dir).flatMap((name) => {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) return name === 'vendor' ? [] : sourceFiles(path);
        return /\.(js|html)$/.test(name) && !name.endsWith('.test.js') ? [path] : [];
    });
}

const files = sourceFiles(PUBLIC).map((path) => ({
    path: relative(PUBLIC, path),
    text: readFileSync(path, 'utf8'),
}));

describe('CSP compatibility & assets', () => {
    it('loads no scripts from other origins', () => {
        const offenders = files.filter(({ text }) =>
            /\.src\s*=\s*['"`]https?:\/\//.test(text) ||
            /<script[^>]+src=["']https?:\/\//i.test(text) ||
            /import\s*\(\s*['"`]https?:\/\//.test(text)
        );
        expect(offenders.map((f) => f.path)).toEqual([]);
    });

    it('uses no inline event handlers or javascript: URLs', () => {
        const offenders = files.filter(({ text }) =>
            /\son(click|change|submit|input|load|error|focus|blur|mouseover|keydown|keyup)\s*=\s*["']/i.test(text) ||
            /javascript:/i.test(text)
        );
        expect(offenders.map((f) => f.path)).toEqual([]);
    });

    it('serves the vendored Chart.js and both Datapup logos', () => {
        const dashboard = readFileSync(join(PUBLIC, 'js/views/dashboard.js'), 'utf8');
        const src = dashboard.match(/CHART_JS_SRC = '([^']+)'/)[1];
        expect(existsSync(join(PUBLIC, src))).toBe(true);
        expect(existsSync(join(PUBLIC, 'images/datapup-logo.jpeg'))).toBe(true);
        expect(existsSync(join(PUBLIC, 'images/datapup-header-logo.jpeg'))).toBe(true);
    });
});
