// The registry is what `schema manifest`, the help and the completions show: a
// choice the parser accepts must be listed there, or an agent never learns it (#11).
import { describe, expect, it } from 'vitest';
import { COMMANDS, GLOBAL_FLAGS, type FlagSpec } from '../../src/commands/registry.js';
import { HASHES } from '../../src/utils/signer.js';
import { cli } from '../helpers/io.js';

const SIGNING = ['cert create', 'cert encode', 'csr create', 'cms sign', 'key check'];

describe('flag choices', () => {
    it('lists every signing --hash the parser accepts, SHA-1 included', () => {
        for (const invocation of SIGNING) {
            const [name, sub] = invocation.split(' ');
            const flags = COMMANDS.find((c) => c.name === name)?.subcommands.find((s) => s.name === sub)?.flags ?? [];
            expect(flags.find((f) => f.name === 'hash')?.value, invocation).toBe(HASHES.join('|'));
        }
    });
});

describe('flag defaults', () => {
    // The help writes a literal default as `(default X)` and one that depends on
    // another flag or on the input as `(default: prose)`. The two directions below
    // make "a default that depends on nothing is in the manifest" a held claim.
    interface Scope { readonly name: string; readonly help: string; readonly flags: readonly FlagSpec[] }

    async function scopes(): Promise<readonly Scope[]> {
        const { COMMAND_USAGE, GLOBAL_USAGE } = await import('../../src/commands/usage.js');
        return [
            { name: 'global', help: GLOBAL_USAGE, flags: GLOBAL_FLAGS },
            ...COMMANDS.map((c) => ({ name: c.name, help: COMMAND_USAGE[c.name] ?? '', flags: [...c.flags, ...c.subcommands.flatMap((s) => s.flags)] })),
        ];
    }

    /** The literal defaults a help text states, per flag: an option line and the lines that continue it. */
    function statedDefaults(help: string): Map<string, string[]> {
        const stated = new Map<string, string[]>();
        let current: string | undefined;
        for (const line of help.split('\n')) {
            const option = /^ {2}--([a-z0-9-]+)/.exec(line);
            if (option !== null) current = option[1];
            else if (!/^ {3,}\S/.test(line)) current = undefined;
            if (current === undefined) continue;
            for (const m of line.matchAll(/\(default ([^;)]+)[;)]/g)) {
                stated.set(current, [...(stated.get(current) ?? []), (m[1] ?? '').replace(/^"(.*)"$/, '$1')]);
            }
        }
        return stated;
    }

    it('states every registry default in the help, as a value the flag accepts', async () => {
        let count = 0;
        for (const scope of await scopes()) {
            const stated = statedDefaults(scope.help);
            for (const f of scope.flags.filter((x) => x.default !== undefined)) {
                count++;
                expect(f.value, `${scope.name} --${f.name}: a boolean flag has no default`).toBeDefined();
                if (f.value?.includes('|') === true) expect(f.value.split('|'), `${scope.name} --${f.name}`).toContain(f.default);
                if (f.value === 'oid') expect(f.default, `${scope.name} --${f.name}`).toMatch(/^\d+(\.\d+)+$/);
                expect(stated.get(f.name), `${scope.name} --${f.name}`).toContain(f.default);
            }
        }
        expect(count).toBeGreaterThanOrEqual(30);
    });

    it('carries every literal default the help states in the registry', async () => {
        for (const scope of await scopes()) {
            for (const [name, values] of statedDefaults(scope.help)) {
                const inRegistry = scope.flags.filter((f) => f.name === name).map((f) => f.default);
                for (const value of values) expect(inRegistry, `${scope.name} --${name} (default ${value})`).toContain(value);
            }
        }
    });

    it('puts the defaults in the manifest, global flags included', async () => {
        const { stdout } = await cli(['schema', 'manifest']);
        const manifest = JSON.parse(stdout) as { globalFlags: FlagSpec[]; commands: { name: string; subcommands?: { name: string; flags: FlagSpec[] }[] }[] };
        expect(manifest.globalFlags.find((f) => f.name === 'pem-mode')?.default).toBe('strict');
        const ocsp = manifest.commands.find((c) => c.name === 'ocsp')?.subcommands ?? [];
        expect(ocsp.find((s) => s.name === 'request')?.flags.find((f) => f.name === 'hash')?.default).toBe('SHA-1');
        expect(ocsp.find((s) => s.name === 'cert-id')?.flags.find((f) => f.name === 'encoding')?.default).toBe('hex');
    });
});
