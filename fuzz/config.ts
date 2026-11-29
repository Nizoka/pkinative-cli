/**
 * pkinative-cli — fuzz target: the configuration file (ADR 0007)
 * ==============================================================
 * The first byte picks an invocation of the registry; the rest is the
 * content of a `.pkinativerc.json`, written to a temporary directory and
 * read by `loadConfig` exactly as `run()` reads one, then merged into an
 * empty flag set with `applyConfigDefaults` and parsed with the global
 * options.
 *
 * The invariant is the security property of ADR 0007, not only the
 * contract of fuzz/_contract.ts: whatever the file holds, the defaults that
 * come out name presentation keys only (CONFIG_KEYS), a switch is a boolean
 * and a value key a string, and only keys the invocation declares are
 * applied. A planted file that got anything else through would change an
 * input, trust, time, a bound or where output is written.
 *
 * @module fuzz/config
 */

import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { COMMANDS, configSections, knownFlags, type CommandSpec } from '../src/commands/registry.js';
import { parseGlobalOptions } from '../src/context.js';
import type { FlagValue } from '../src/utils/args.js';
import { applyConfigDefaults, CONFIG_FILENAME, CONFIG_KEYS, CONFIG_VALUE_KEYS, loadConfig } from '../src/utils/config.js';
import { assertPrototypeClean, invariant, refusalOnly } from './_contract.js';

const DIR = mkdtempSync(join(tmpdir(), 'pkinative-cli-fuzz-config-'));
const FILE = join(DIR, CONFIG_FILENAME);
process.on('exit', () => rmSync(DIR, { recursive: true, force: true }));

const SECTIONS = configSections();

/** Every invocation of the registry: a command, or one of its subcommands. */
export const INVOCATIONS: ReadonlyArray<readonly [CommandSpec, string | undefined]> = COMMANDS.flatMap((c): Array<readonly [CommandSpec, string | undefined]> =>
    c.subcommands.length === 0 ? [[c, undefined]] : c.subcommands.map((s) => [c, s.name]));

function checkDefaults(defaults: Readonly<Record<string, FlagValue>>): void {
    for (const [key, value] of Object.entries(defaults)) {
        invariant(CONFIG_KEYS.includes(key), `the file set "${key}", which is not a presentation key (ADR 0007)`);
        const valued = CONFIG_VALUE_KEYS.includes(key);
        invariant(valued ? typeof value === 'string' : typeof value === 'boolean', `"${key}" came out as ${Array.isArray(value) ? 'a list' : typeof value}`);
    }
}

/**
 * @param data Bytes chosen by the fuzzer: an invocation selector, then the file.
 */
export function fuzz(data: Uint8Array): void {
    const [spec, sub] = INVOCATIONS[(data[0] ?? 0) % INVOCATIONS.length] as readonly [CommandSpec, string | undefined];
    writeFileSync(FILE, data.subarray(1));
    refusalOnly(() => {
        const loaded = loadConfig(spec.name, sub, SECTIONS, FILE, DIR);
        checkDefaults(loaded.defaults);
        const known = knownFlags(spec, sub);
        const merged = applyConfigDefaults({ flags: Object.create(null) as Record<string, FlagValue>, positionals: [] }, loaded.defaults, known);
        for (const key of merged.applied) invariant(known.has(key), `applied "${key}", which ${spec.name}${sub === undefined ? '' : ` ${sub}`} does not declare`);
        parseGlobalOptions(merged.args, {});
    });
    assertPrototypeClean();
}

export default fuzz;
