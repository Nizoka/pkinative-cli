// The registry is what `schema manifest`, the help and the completions show: a
// choice the parser accepts must be listed there, or an agent never learns it (#11).
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { COMMANDS, GLOBAL_FLAGS, type FlagSpec } from '../../src/commands/registry.js';
import { LIMIT_FLAG_NAMES } from '../../src/utils/limits.js';
import { HASHES } from '../../src/utils/signer.js';
import { AT, cli, envelope, fixture } from '../helpers/io.js';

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
            // The 22 limits are stated by `pkinative limits`, which the help points at: held below.
            for (const f of scope.flags.filter((x) => x.default !== undefined && !LIMIT_FLAG_NAMES.includes(x.name))) {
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

    it('never writes a number as a default outside the (default N) form', async () => {
        // `(60000)` and `(default: 60000)` once stated a fixed value the registry did not carry (audit D-24, V-03).
        for (const scope of await scopes()) {
            for (const line of scope.help.split('\n')) expect(line, scope.name).not.toMatch(/\((?:default: )?\d[\d ]*\)/);
        }
    });

    it('never writes one of a flag\'s own choices as a (default: …) behaviour', async () => {
        // `(default: upper)` would state a fixed value in the form the test above does not read (audit V-03).
        for (const scope of await scopes()) {
            let current: FlagSpec | undefined;
            for (const line of scope.help.split('\n')) {
                const option = /^ {2}--([a-z0-9-]+)/.exec(line);
                if (option !== null) current = scope.flags.find((f) => f.name === option[1]);
                const behaviour = /\(default: ([^;,)]+)\)/.exec(line)?.[1];
                if (behaviour !== undefined) expect(current?.value?.split('|') ?? [], `${scope.name}: ${line.trim()}`).not.toContain(behaviour);
            }
        }
    });

    it('gives --policy the initial policy set the engine uses when none is given: anyPolicy', async () => {
        const registry = JSON.parse(readFileSync('docs/data/pkinative/defaults.json', 'utf8')) as { defaults: { option: string; default: string }[] };
        expect(registry.defaults.find((d) => d.option === 'initialPolicySet')?.default).toContain('user-initial-policy-set of anyPolicy');
        const chain = COMMANDS.find((c) => c.name === 'chain')?.subcommands ?? [];
        expect(chain.map((s) => s.flags.find((f) => f.name === 'policy')?.default)).toEqual(['2.5.29.32.0', '2.5.29.32.0', '2.5.29.32.0']);
        // Giving the default is the same call as leaving the flag out.
        const argv = ['chain', 'verify', fixture('leaf.crt.pem'), '--trust', fixture('root.crt.pem'), '--untrusted', fixture('inter.crt.pem'), '--at', AT, '--json'];
        const absent = await cli(argv);
        expect(absent.code).toBe(0);
        expect((await cli([...argv, '--policy', '2.5.29.32.0'])).stdout).toBe(absent.stdout);
    });

    it('gives each limit flag the bound pkinative limits reports', async () => {
        const report = JSON.parse((await cli(['limits', '--json'])).stdout) as { limits: { flag: string; default: number }[] };
        expect(report.limits).toHaveLength(LIMIT_FLAG_NAMES.length);
        for (const limit of report.limits) {
            expect(GLOBAL_FLAGS.find((f) => `--${f.name}` === limit.flag)?.default, limit.flag).toBe(String(limit.default));
        }
    });

    it('gives the tolerances the defaults of the engine registry', () => {
        const registry = JSON.parse(readFileSync('docs/data/pkinative/defaults.json', 'utf8')) as unknown;
        const text = JSON.stringify(registry);
        // The vendored registry quotes the engine source: `staleTolerance ?? 0`, `futureTolerance ?? MINUTE`, `MINUTE = 60_000`.
        expect(text).toContain('input.staleTolerance ?? 0');
        expect(text).toContain('input.futureTolerance ?? MINUTE');
        expect(text).toContain('const MINUTE = 60_000;');
        const flags = COMMANDS.flatMap((c) => c.subcommands.flatMap((s) => s.flags));
        expect(flags.filter((f) => f.name === 'stale-tolerance').map((f) => f.default)).toEqual(['0', '0']);
        expect(flags.filter((f) => f.name === 'future-tolerance').map((f) => f.default)).toEqual(['60000']);
    });

    it('gives each artefact invocation the encoding it writes when --encoding is absent', async () => {
        const F = (name: string): string => fixture(name);
        const S = (name: string): string => resolve('samples/inputs', name);
        const argv: Readonly<Record<string, readonly string[]>> = {
            'pem decode': [F('leaf.crt.pem'), '--index', '0'],
            'oid encode': ['1.2.3'],
            'asn1 decode': [F('leaf.crt.der'), '--reencode'],
            'asn1 encode': ['--spec', S('asn1-spec.json')],
            'cert create': ['--spec', S('ca.json'), '--key', F('ed25519.key.pem')],
            'cert encode': ['subject-alt-name', '--spec', S('san.json')],
            'csr create': ['--spec', S('csr.json'), '--key', F('leaf.key.pem')],
            'ocsp request': ['--cert', F('leaf.crt.pem'), '--issuer', F('inter.crt.pem')],
            'ocsp cert-id': ['--cert', F('leaf.crt.pem'), '--issuer', F('inter.crt.pem')],
            'cms sign': ['--content', F('content.txt'), '--cert', F('leaf.crt.pem'), '--key', F('leaf.key.pem')],
            'cms add-attribute': [F('attached.p7s'), '--attribute', S('attribute.der')],
            'tsp request': ['--data', F('content.txt')],
        };
        const declared = COMMANDS.flatMap((c) => c.subcommands.map((s) => ({ invocation: `${c.name} ${s.name}`, encoding: s.flags.find((f) => f.name === 'encoding')?.default })))
            .filter((x) => x.encoding !== undefined);
        // No fixture token stamps a signature value, so add-timestamp cannot run to its artefact; it shares add-attribute's writer.
        expect(declared.map((x) => x.invocation).filter((i) => argv[i] === undefined)).toEqual(['cms add-timestamp']);
        for (const { invocation, encoding } of declared.filter((x) => argv[x.invocation] !== undefined)) {
            const r = await cli([...invocation.split(' '), ...(argv[invocation] ?? []), '--dry-run', '--json']);
            expect(r.code, invocation).toBe(0);
            expect(envelope(r.stderr)['encoding'], invocation).toBe(encoding);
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
