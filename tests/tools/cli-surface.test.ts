import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { computeSurface, ENV_VARS, ledgerOf, serialiseSurface, surfaceDelta, surfaceSyncFindings, SURFACE_PATH } from '../../scripts/lib/cli-surface.js';

const NODE = '^22.22.2 || ^24.14.1 || ^25.8.2 || >=26.0.0';
const base = { releasedOn: '2026-11-29', previous: null, previousSurface: null, ledger: [], node: NODE };
type Surface = { lists: Record<string, string[]>; counts: Record<string, number>; structured: { commands: { name: string }[]; flagDefaults: Record<string, string> } };

describe('cli surface (issue #16, the satellite surface contract)', () => {
    it('derives every count from the list of the same name', () => {
        const s = computeSurface(base) as Surface;
        for (const [name, list] of Object.entries(s.lists)) expect(s.counts[name], name).toBe(list.length);
        expect(s.counts['commandsWithoutSubcommands']).toBe(6);
        expect(s.lists['commands']).toHaveLength(19);
        expect(s.lists['invocations']).toContain('acert verify-signature');
        expect(s.structured.commands.map((c) => c.name)).toEqual(s.lists['commands']);
        expect(s.structured.flagDefaults['tsp request.hash']).toBe('SHA-256');
        // Global defaults too, the 22 limits among them: every default of the manifest is in the surface file.
        expect(s.structured.flagDefaults['global.pem-mode']).toBe('strict');
        expect(s.structured.flagDefaults['global.max-depth']).toBe('64');
    });

    it('names every PKINATIVE_* variable src/ reads, and no other', () => {
        const read = new Set<string>();
        const walk = (dir: string): void => {
            for (const e of readdirSync(dir, { withFileTypes: true })) {
                if (e.isDirectory()) walk(join(dir, e.name));
                else {
                    const text = readFileSync(join(dir, e.name), 'utf8');
                    // env['PKINATIVE_X'], or a constant that holds the name: const X_ENV = 'PKINATIVE_X'; … env[X_ENV]
                    for (const m of text.matchAll(/env\[['"](PKINATIVE_[A-Z_]+)['"]\]/g)) read.add(m[1] as string);
                    for (const m of text.matchAll(/const (\w+) = '(PKINATIVE_[A-Z_]+)'/g)) if (text.includes(`env[${m[1] as string}]`)) read.add(m[2] as string);
                }
            }
        };
        walk('src');
        expect([...read].sort()).toEqual([...ENV_VARS].sort());
    });

    it('diffs lists and flags against the previous release', () => {
        const delta = surfaceDelta({ lists: { commands: ['pem', 'old'] }, structured: { commands: [{ name: 'pem', group: 'Encodings', summary: '', subcommands: [{ name: 'decode', summary: '', flags: [{ name: 'input' }, { name: 'gone' }] }] }, { name: 'doctor', group: 'Meta', summary: '', flags: [] }] } },
            { commands: ['pem', 'acert'] }, { 'pem decode': ['input', 'index'], doctor: ['format'], 'acert inspect': ['input'] });
        expect(delta).toEqual({
            commands: { added: ['acert'], removed: ['old'] },
            'flags:pem decode': { added: ['index'], removed: ['gone'] },
            'flags:doctor': { added: ['format'], removed: [] },
        });
        expect(surfaceDelta(null, { commands: ['x'] }, {})).toEqual({});
        expect(surfaceDelta({ lists: { commands: ['x'] } }, { commands: ['x'] }, { x: [] })).toEqual({});
    });

    it('reads the Downstream integration notes into the ledger', () => {
        expect(ledgerOf('# v\n\n## Downstream integration notes\n\n- one\n  continued\n- two\n\n## Links\n- not this\n')).toEqual(['one continued', 'two']);
        expect(ledgerOf('# v\n\n## Downstream integration notes\n- last\n')).toEqual(['last']);
        expect(ledgerOf('# no section\n')).toEqual([]);
    });

    it('holds the committed file to a fresh computation, release-time facts excepted', () => {
        const committed = readFileSync(SURFACE_PATH, 'utf8');
        const pkg = JSON.parse(readFileSync('package.json', 'utf8')) as { version: string; engines: { node: string } };
        const note = readFileSync(`release-notes/v${pkg.version}.md`, 'utf8');
        expect(surfaceSyncFindings(committed, note, pkg.engines.node)).toEqual([]);
        const changed = JSON.parse(committed) as Surface;
        changed.lists['commands']?.push('ghost');
        expect(surfaceSyncFindings(serialiseSurface(changed), note, pkg.engines.node)[0]).toMatch(/stale \(lists\)/);
        expect(surfaceSyncFindings(committed.trimEnd(), note, pkg.engines.node)[0]).toMatch(/stale \(formatting\)/);
        expect(surfaceSyncFindings(null, note, pkg.engines.node)[0]).toMatch(/missing/);
        expect(surfaceSyncFindings(committed, null, pkg.engines.node).length).toBeLessThanOrEqual(1);
    });
});
