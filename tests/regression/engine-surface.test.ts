import { existsSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { changelogBullets } from '../../scripts/lib/changelog.js';

interface Item {
    readonly id: number;
    readonly section: string;
    readonly bullet: string;
    readonly waiver?: 'LIB' | 'TOOLING' | 'DOCS' | 'tested-upstream';
    readonly note?: string;
    readonly tests?: readonly { file: string; name: string }[];
}

const matrix = JSON.parse(readFileSync('tests/regression/engine-surface.json', 'utf8')) as { engine: string; entries: { version: string; items: Item[] }[] };

describe('engine surface (every adopted pkinative CHANGELOG entry)', () => {
    it('pins the engine of the latest entry', () => {
        const pkg = JSON.parse(readFileSync('package.json', 'utf8')) as { dependencies: Record<string, string> };
        expect(pkg.dependencies['pkinative']).toBe(`^${matrix.engine}`);
        expect(matrix.entries.at(-1)?.version).toBe(matrix.engine);
        expect(matrix.entries.map((e) => e.version)).toEqual(['1.0.0', '1.1.0']);
    });

    for (const entry of matrix.entries) {
        describe(`pkinative ${entry.version}`, () => {
            const bullets = changelogBullets(readFileSync(`docs/data/pkinative/changelog-${entry.version}.md`, 'utf8'));

            it('maps every bullet of the entry exactly once, in order', () => {
                expect(entry.items.map((i) => i.bullet)).toEqual(bullets.map((b) => b.title));
                expect(entry.items.map((i) => i.id)).toEqual(bullets.map((_, i) => i + 1));
            });

            it('gives each bullet tests or a typed waiver, and tested-upstream both', () => {
                for (const item of entry.items) {
                    const hasTests = (item.tests ?? []).length > 0;
                    if (item.waiver === undefined) expect(hasTests, `#${item.id}`).toBe(true);
                    else if (item.waiver === 'tested-upstream') expect(hasTests && item.note !== undefined, `#${item.id}`).toBe(true);
                    else expect(!hasTests && (item.note ?? '').length > 0, `#${item.id}`).toBe(true);
                }
            });

            it('names tests that exist in the named files', () => {
                for (const item of entry.items) {
                    for (const t of item.tests ?? []) {
                        expect(existsSync(t.file), `#${item.id} ${t.file}`).toBe(true);
                        expect(readFileSync(t.file, 'utf8').includes(`it('${t.name}'`), `#${item.id} "${t.name}" in ${t.file}`).toBe(true);
                    }
                }
            });
        });
    }
});
