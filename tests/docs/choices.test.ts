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
