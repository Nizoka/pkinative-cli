import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { COMMANDS } from '../../src/commands/registry.js';
import { PKI_TO_CLI } from '../../src/utils/pkierr.js';
import { RUNTIME_VIA, surfaceDocument } from '../../scripts/lib/surface.js';

const frozen = JSON.parse(readFileSync('docs/data/pkinative/api.frozen.json', 'utf8')) as { exports: { name: string; kind: string }[] };
const runtime = frozen.exports.filter((e) => e.kind !== 'type').map((e) => e.name);

function sources(dir: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, entry.name);
        if (entry.isDirectory()) Object.assign(out, sources(p));
        else if (p.endsWith('.ts')) out[p.replace(/\\/g, '/')] = readFileSync(p, 'utf8');
    }
    return out;
}
const SRC = sources('src');
const BRIDGE = 'src/core-bridge/index.ts';

const INVOCATIONS = new Set(['*', ...COMMANDS.flatMap((c) => (c.subcommands.length === 0 ? [c.name] : c.subcommands.map((s) => `${c.name} ${s.name}`)))]);

/** Every src/ file a command's module reaches through its relative imports, the bridge excluded. */
function closure(file: string, seen = new Set<string>()): Set<string> {
    if (seen.has(file) || file === BRIDGE) return seen;
    seen.add(file);
    const dir = file.slice(0, file.lastIndexOf('/'));
    for (const m of (SRC[file] ?? '').matchAll(/from '(\.\.?\/[^']+)\.js'/g)) {
        const parts = `${dir}/${m[1] as string}.ts`.split('/');
        const out: string[] = [];
        for (const p of parts) {
            if (p === '..') out.pop();
            else if (p !== '.') out.push(p);
        }
        closure(out.join('/'), seen);
    }
    return seen;
}

describe('surface matrix', () => {
    it('names, for each runtime export, only invocations whose code references it (audit B-12)', () => {
        const wrong: string[] = [];
        for (const [name, via] of Object.entries(RUNTIME_VIA)) {
            for (const invocation of via) {
                if (invocation === '*') continue;
                const files = closure(`src/commands/${invocation.split(' ')[0] as string}.ts`);
                if (![...files].some((f) => new RegExp(`\\b${name}\\b`).test(SRC[f] ?? ''))) wrong.push(`${name} → ${invocation}`);
            }
        }
        expect(wrong).toEqual([]);
    });

    it('reaches every one of the 329 exports', () => {
        const doc = surfaceDocument() as { counts: Record<string, number>; exports: { name: string; via: string[] }[] };
        expect(doc.counts).toEqual({ exports: 329, capability: 121, typeOnly: 208 });
        const unreached = doc.exports.filter((e) => e.via.length === 0).map((e) => e.name);
        expect(unreached).toEqual([]);
    });

    it('maps exactly the runtime exports, to commands that exist', () => {
        expect(Object.keys(RUNTIME_VIA).sort()).toEqual([...runtime].sort());
        for (const [name, via] of Object.entries(RUNTIME_VIA)) {
            for (const v of via) expect(INVOCATIONS.has(v), `${name} → ${v}`).toBe(true);
        }
    });

    it('re-exports every runtime export from the bridge and uses each outside it', () => {
        const bridge = SRC[BRIDGE] as string;
        for (const name of runtime) {
            expect(new RegExp(`^\\s+${name},$`, 'm').test(bridge), `bridge re-exports ${name}`).toBe(true);
            const users = Object.entries(SRC).filter(([f, t]) => f !== BRIDGE && new RegExp(`\\b${name}\\b`).test(t));
            expect(users.length, `${name} is used by a command`).toBeGreaterThan(0);
        }
    });

    it('imports pkinative through core-bridge only', () => {
        for (const [file, text] of Object.entries(SRC)) {
            if (file === BRIDGE) continue;
            expect(/from ['"]pkinative['"]/.test(text), file).toBe(false);
        }
    });

    it('commits the generated matrix', () => {
        expect(readFileSync('docs/data/core-exports.json', 'utf8')).toBe(JSON.stringify(surfaceDocument(), null, 2) + '\n');
    });

    it('vendors the pinned engine registries at schemaVersion 1', () => {
        for (const f of ['errors', 'reasons', 'diagnostics', 'limits', 'defaults', 'surfaces']) {
            const doc = JSON.parse(readFileSync(`docs/data/pkinative/${f}.json`, 'utf8')) as { schemaVersion: number };
            expect(doc.schemaVersion, f).toBe(1);
        }
        expect(JSON.parse(readFileSync('docs/data/pkinative/api.frozen.json', 'utf8')).frozenAt).toBe('1.0.0');
        // The frozen error registry: the codes PKI_TO_CLI maps are exactly the frozen ones.
        const frozen = JSON.parse(readFileSync('docs/data/pkinative/errors.frozen.json', 'utf8')) as { schemaVersion: number; codes: { code: string }[] };
        expect(frozen.schemaVersion).toBe(1);
        expect(frozen.codes.map((c) => c.code).sort()).toEqual(Object.keys(PKI_TO_CLI).sort());
    });

    it('matches the runtime surface of the installed engine', async () => {
        const engine = await import('pkinative');
        const installed = Object.keys(engine).filter((k) => k !== 'default').sort();
        expect(installed).toEqual([...runtime].sort());
    });
});
