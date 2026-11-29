/**
 * pkinative-cli — seed corpora of the fuzz targets
 * ================================================
 * A coverage-guided fuzzer started from random bytes spends its first hours
 * rediscovering that a command line has a command and a config file is a
 * JSON object. Started from inputs that already parse, it is inside the
 * grammar on the first mutation. The seeds come from the registry itself —
 * every invocation with every flag it declares — and from the fixtures, so
 * a new command or flag is a new seed without an edit here.
 *
 * Two readers: .clusterfuzzlite/build.sh writes them as files
 * (`npx tsx fuzz/_seeds.ts <dir>` → `<dir>/<target>/<n>`) and zips them as
 * `<target>_seed_corpus.zip`; tests/tools/fuzz-targets.test.ts runs every
 * target over every seed, and over seeded mutations of them, on every gate
 * run.
 *
 * @module fuzz/_seeds
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { COMMANDS, GLOBAL_FLAGS, type FlagSpec } from '../src/commands/registry.js';
import { CONFIG_KEYS, CONFIG_VALUE_KEYS } from '../src/utils/config.js';
import { INVOCATIONS } from './config.js';

/** The targets of fuzz/, the names .clusterfuzzlite/build.sh compiles. */
export const TARGETS = ['argv', 'config', 'input', 'projection', 'wire'] as const;
export type Target = (typeof TARGETS)[number];

const ROOT = resolve(import.meta.dirname, '..');
const encoder = new TextEncoder();
const bytes = (s: string): Uint8Array => encoder.encode(s);

function flagTokens(f: FlagSpec): string[] {
    return f.value === undefined ? [`--${f.name}`] : [`--${f.name}`, f.value === 'file' ? 'x.pem' : '1'];
}

function argvSeeds(): Uint8Array[] {
    const lines: string[][] = [
        [], ['--version'], ['--json', '--version'], ['--help'],
        ['cert', 'inspect', 'x.pem', '--json', '--fields', 'subject,validity.notAfter', '--summary'],
        ['--json', 'limits', '--max-depth', '7', '--max-input-bytes', '64k'],
        ['cert', 'inspect', '--input', '-', '--pem-mode', 'lax', '--', '-not-a-flag'],
        ['chain', 'verify', 'leaf.pem', '--at', '2027-01-01T00:00:00Z', '--strict'],
    ];
    for (const c of COMMANDS) {
        if (c.subcommands.length === 0) lines.push([c.name, ...c.flags.flatMap(flagTokens)]);
        for (const s of c.subcommands) lines.push([c.name, s.name, ...[...c.flags, ...s.flags].flatMap(flagTokens)]);
    }
    lines.push(GLOBAL_FLAGS.flatMap(flagTokens));
    return lines.map((l) => bytes(l.join('\0')));
}

function configSeeds(): Uint8Array[] {
    const docs: unknown[] = [
        {},
        Object.fromEntries(CONFIG_KEYS.map((k) => [k, CONFIG_VALUE_KEYS.includes(k) ? 'json' : true])),
        { json: true, cert: { format: 'pem' }, 'cert inspect': { fields: 'subject', summary: true } },
        { pretty: true, strict: false, encoding: 'der' },
    ];
    const out: Uint8Array[] = [];
    docs.forEach((doc, k) => {
        const selector = Uint8Array.of(k % INVOCATIONS.length);
        const body = bytes(JSON.stringify(doc));
        const seed = new Uint8Array(1 + body.length);
        seed.set(selector);
        seed.set(body, 1);
        out.push(seed);
    });
    return out;
}

function projectionSeeds(): Uint8Array[] {
    const report = { subject: { commonName: 'Test Root', country: 'FR' }, validity: { notBefore: 1, notAfter: 2 }, extensions: [{ oid: '2.5.29.19', critical: true }, { oid: '2.5.29.15' }], reasons: [] };
    return [
        `subject\0${JSON.stringify(report)}`,
        `subject.commonName, extensions.oid,,validity\0${JSON.stringify(report)}`,
        `extensions.critical,extensions.oid\0${JSON.stringify([report, report])}`,
        `a.b.c\0not json`,
    ].map(bytes);
}

function wireSeeds(): Uint8Array[] {
    return [
        Uint8Array.of(0, 0, 0, 0, 0, 0, 0, 0, 42),
        Uint8Array.of(1, 4, 0xde, 0xad, 0xbe, 0xef, 3, 2, 0x68, 0x69, 9, 2),
        Uint8Array.of(2, 0x7f, 0xf8, 0, 0, 0, 0, 0, 0, 6, 7, 8, 10, 3, 0, 1, 2),
        Uint8Array.of(5, 4, 1, 11, 1, 12, 13, 3, 0x6f, 0x6f, 0x70, 0, 14, 7, 15, 2, 1, 0, 2, 0, 16, 9, 8),
        Uint8Array.of(5, 9, 1, 17),
    ];
}

function inputSeeds(): Uint8Array[] {
    const pem = readFileSync(join(ROOT, 'tests', 'fixtures', 'pki', 'root.crt.pem'));
    const der = readFileSync(join(ROOT, 'tests', 'fixtures', 'pki', 'inter.crl.der'));
    return [
        new Uint8Array(pem.subarray(0, 96)),
        Uint8Array.of(0xef, 0xbb, 0xbf, 0x0d, 0x0a, ...bytes('-----BEGIN CERTIFICATE-----')),
        new Uint8Array(der.subarray(0, 96)),
        bytes('0x01:02:0A ff'),
        bytes(' DE AD BE EF '),
    ];
}

/** The seeds of one target. */
export function seeds(target: Target): Uint8Array[] {
    switch (target) {
        case 'argv': return argvSeeds();
        case 'config': return configSeeds();
        case 'input': return inputSeeds();
        case 'projection': return projectionSeeds();
        case 'wire': return wireSeeds();
    }
}

/** Write every target's seeds under `dir/<target>/<n>`. */
export function writeSeeds(dir: string): void {
    for (const target of TARGETS) {
        mkdirSync(join(dir, target), { recursive: true });
        seeds(target).forEach((seed, n) => writeFileSync(join(dir, target, String(n)), seed));
    }
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(import.meta.filename)) {
    const dir = process.argv[2];
    if (dir === undefined) {
        process.stderr.write('usage: npx tsx fuzz/_seeds.ts <dir>\n');
        process.exit(2);
    }
    writeSeeds(dir);
}
