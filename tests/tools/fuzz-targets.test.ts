import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { mutate, prng } from '../helpers/prng.js';
import { CliError, ErrorCode } from '../../src/utils/error.js';
import { InvariantError, refusalOnly } from '../../fuzz/_contract.js';
import { seeds, TARGETS, type Target } from '../../fuzz/_seeds.js';
import { fuzz as argv } from '../../fuzz/argv.js';
import { fuzz as config } from '../../fuzz/config.js';
import { fuzz as input, looksLikePemReference } from '../../fuzz/input.js';
import { fuzz as projection } from '../../fuzz/projection.js';
import { fuzz as wire, valueOf } from '../../fuzz/wire.js';

// ── The coverage-guided targets, held on every gate run (ADR 0008) ────
//
// ClusterFuzzLite runs fuzz/*.ts, bundled, for minutes a pull request and
// half an hour a week (.github/workflows/fuzz.yml), and is not a required
// check. What this file adds is the link to the blocking half: the same
// targets run here against src/, over their seeds and seeded mutations of
// them, so a target that stopped loading, that stopped reaching the parser,
// or that started swallowing the exceptions it exists to surface, goes red
// in seconds instead of fuzzing nothing for a week. Seeded (tests/helpers/
// prng.ts): a failure reproduces from its seed.

const ROOT = process.cwd();
const FUZZERS: Readonly<Record<Target, (data: Uint8Array) => void>> = { argv, config, input, projection, wire };

describe('the fuzz targets', () => {
    it('are exactly the targets build.sh compiles and the seeds name', () => {
        const files = readdirSync(join(ROOT, 'fuzz')).filter((f) => f.endsWith('.ts') && !f.startsWith('_')).map((f) => f.slice(0, -3)).sort();
        expect(files).toEqual([...TARGETS]);
        expect(Object.keys(FUZZERS).sort()).toEqual([...TARGETS]);
        const build = readFileSync(join(ROOT, '.clusterfuzzlite', 'build.sh'), 'utf8').replace(/\r\n/g, '\n');
        expect(/^TARGETS="([a-z ]+)"$/m.exec(build)?.[1]?.split(' ')).toEqual([...TARGETS]);
        expect(build).toContain('compile_javascript_fuzzer pkinative-cli "dist/fuzz/${target}.js" --sync');
    });

    it.each(TARGETS)('%s holds its invariants over its seeds and 300 seeded mutations of them', (target) => {
        const run = FUZZERS[target];
        const corpus = seeds(target);
        expect(corpus.length).toBeGreaterThan(0);
        const rand = prng(0x5eed + TARGETS.indexOf(target));
        for (const seed of corpus) run(seed);
        for (let i = 0; i < 300; i++) run(mutate(rand, corpus[i % corpus.length] as Uint8Array));
        for (let i = 0; i < 100; i++) run(Uint8Array.from({ length: Math.floor(rand() * 64) }, () => Math.floor(rand() * 256)));
    });
});

describe('the contract of fuzz/_contract.ts', () => {
    it('treats a refusal with a stable class as a result, and rethrows everything else', () => {
        expect(() => refusalOnly(() => { throw new CliError('bad flag', 2); })).not.toThrow();
        expect(() => refusalOnly(() => { throw new CliError('defect', 1, ErrorCode.RUNTIME); })).toThrow('defect');
        expect(() => refusalOnly(() => { throw new TypeError('x is undefined'); })).toThrow(TypeError);
        expect(() => refusalOnly(() => { throw new InvariantError('broken'); })).toThrow(/pkinative-cli fuzz: broken/);
    });

    it('reaches the parsers: a refusal is reached and an acceptance is reached', () => {
        // argv: an unknown flag is refused, a sound line passes; both without a throw.
        const line = (tokens: string[]): Uint8Array => new TextEncoder().encode(tokens.join('\0'));
        expect(() => argv(line(['cert', 'inspect', '--no-such-flag']))).not.toThrow();
        expect(() => argv(line(['--json', 'limits', '--max-depth', '7']))).not.toThrow();
        // config: a key outside CONFIG_KEYS is refused (E_USAGE), never applied.
        expect(() => config(Uint8Array.of(0, ...new TextEncoder().encode('{"at":"2020-01-01T00:00:00Z"}')))).not.toThrow();
        expect(looksLikePemReference(new TextEncoder().encode('﻿ \n-----BEGIN X'))).toBe(true);
        expect(() => input(new TextEncoder().encode('-----BEGIN '))).not.toThrow();
        expect(() => projection(new TextEncoder().encode('a\0{"a":[1,{"b":2}]}'))).not.toThrow();
        // wire: the cycle opcode builds a cycle, which is refused as one, and only as one.
        expect(valueOf(Uint8Array.of(5, 9, 1, 17)).cyclic).toBe(true);
        expect(() => wire(Uint8Array.of(5, 9, 1, 17))).not.toThrow();
    });
});
