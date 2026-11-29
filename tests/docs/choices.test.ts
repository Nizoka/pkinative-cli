// The registry is what `schema manifest`, the help and the completions show: a
// choice the parser accepts must be listed there, or an agent never learns it (#11).
import { describe, expect, it } from 'vitest';
import { COMMANDS } from '../../src/commands/registry.js';
import { HASHES } from '../../src/utils/signer.js';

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
    it('states every registry default in the help of the command, and only for a valued flag of its choices', async () => {
        const { COMMAND_USAGE } = await import('../../src/commands/usage.js');
        const withDefault = COMMANDS.flatMap((c) => [...c.flags, ...c.subcommands.flatMap((s) => s.flags)].filter((f) => f.default !== undefined).map((f) => ({ c: c.name, f })));
        expect(withDefault.length).toBeGreaterThanOrEqual(4);
        for (const { c, f } of withDefault) {
            expect(f.value?.split('|'), `${c} --${f.name}`).toContain(f.default);
            const line = (COMMAND_USAGE[c] ?? '').split('\n').find((l) => l.trimStart().startsWith(`--${f.name} `));
            expect(line, `${c} --${f.name}`).toContain(`(default ${f.default ?? ''})`);
        }
    });
});
